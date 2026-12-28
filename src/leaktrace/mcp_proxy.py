"""Guarded stdio proxy for MCP JSON-RPC servers.

The proxy forwards newline-delimited JSON-RPC 2.0 between an MCP client and a
child MCP server. Client ``tools/call`` arguments are checked by ``ToolGuard``
before forwarding; tool results are observed after the server responds and are
replaced with a generic error if observation fails. When result masking is
enabled, detected secrets are masked before forwarding and uninspectable server
lines fail closed. Only protocol bytes go to stdout; the proxy never prints
user-facing output and never stores raw values.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, BinaryIO, Sequence

from .errors import LeakBlockedError, LeakTraceError
from .tool_guard import ToolGuard

__all__ = ["MAX_RPC_MESSAGE_BYTES", "run_mcp_proxy"]

MAX_RPC_MESSAGE_BYTES = 10_000_000
_BLOCKED_CODE = -32001
_INTERNAL_CODE = -32603
_PARSE_ERROR_CODE = -32700
_INVALID_REQUEST_CODE = -32600
_IO_CHUNK = 65_536
_WAIT_SLICE = 0.05
_SHUTDOWN_GRACE = 2.0


def _read_limited_line(stream: BinaryIO, limit: int) -> tuple[bytes, bool, bool]:
    """Return ``(line, oversize, eof)`` and drain any oversize line."""
    chunk = stream.readline(limit + 1)
    if not chunk:
        return b"", False, True
    if len(chunk) <= limit:
        return chunk, False, False
    if len(chunk) == limit + 1 and chunk.endswith(b"\n"):
        return chunk, False, False
    while True:
        more = stream.readline(_IO_CHUNK)
        if not more or more.endswith(b"\n"):
            break
    return b"", True, False


def _id_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _call_id_from_request_id(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _encode_message(message: dict[str, Any]) -> bytes:
    return (
        json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        + b"\n"
    )


class _Proxy:
    def __init__(
        self,
        guard: ToolGuard,
        proc: subprocess.Popen[bytes],
        client_in: BinaryIO,
        client_out: BinaryIO,
        *,
        mask_results: bool = False,
        block_sensitive_reads: bool = False,
        monitor: bool = False,
    ) -> None:
        self.guard = guard
        self.proc = proc
        self.client_in = client_in
        self.client_out = client_out
        self.mask_results = bool(mask_results)
        self.block_sensitive_reads = bool(block_sensitive_reads)
        self.monitor = bool(monitor)
        self._pending: dict[str, tuple[str, Any]] = {}
        self._pending_lock = threading.Lock()
        self._out_lock = threading.Lock()
        self.client_done = threading.Event()

    # ------------------------------------------------------------------- I/O
    def _write_server(self, line: bytes) -> bool:
        if self.proc.stdin is None:
            return False
        try:
            self.proc.stdin.write(line)
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def _write_client(self, line: bytes) -> bool:
        try:
            with self._out_lock:
                self.client_out.write(line)
                self.client_out.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def _send_error(self, request_id: Any, code: int, message: str) -> None:
        self._write_client(
            _encode_message(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": code, "message": message},
                }
            )
        )

    # --------------------------------------------------------- client lines
    @staticmethod
    def _tool_call_parts(message: dict[str, Any]) -> tuple[str, Any]:
        params = message.get("params")
        if isinstance(params, dict):
            raw_name = params.get("name")
            tool_name = (
                raw_name
                if isinstance(raw_name, str) and raw_name.strip()
                else "unknown"
            )
            if "arguments" in params:
                arguments = params.get("arguments")
            else:
                arguments = {
                    key: value for key, value in params.items() if key != "name"
                }
        else:
            tool_name = "unknown"
            arguments = params
        return tool_name, arguments

    def process_client_line(self, raw_line: bytes) -> bytes | None:
        """Inspect one client line; return bytes to forward or ``None``."""
        if not raw_line.strip():
            return None
        try:
            message = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            self._send_error(None, _PARSE_ERROR_CODE, "Parse error")
            return None
        if isinstance(message, list) or not isinstance(message, dict):
            self._send_error(None, _INVALID_REQUEST_CODE, "Invalid Request")
            return None
        if message.get("method") != "tools/call":
            return raw_line
        tool_name, arguments = self._tool_call_parts(message)
        has_id = "id" in message
        request_id = message.get("id")
        try:
            self.guard.check_tool_call(
                tool_name,
                arguments,
                session_id=None,
                block_sensitive_reads=self.block_sensitive_reads,
                monitor=self.monitor,
            )
        except LeakBlockedError as exc:
            if has_id:
                self._send_error(request_id, _BLOCKED_CODE, str(exc))
            return None
        except Exception:
            if has_id:
                self._send_error(
                    request_id, _INTERNAL_CODE, "leaktrace tool guard error"
                )
            return None
        if has_id:
            with self._pending_lock:
                self._pending[_id_key(request_id)] = (tool_name, arguments)
        return raw_line

    def pump_client(self) -> None:
        try:
            while True:
                raw_line, oversize, eof = _read_limited_line(
                    self.client_in, MAX_RPC_MESSAGE_BYTES
                )
                if eof:
                    break
                if oversize:
                    self._send_error(None, _PARSE_ERROR_CODE, "Parse error")
                    continue
                try:
                    outgoing = self.process_client_line(raw_line)
                except Exception:
                    self._send_error(
                        None, _INTERNAL_CODE, "leaktrace tool guard error"
                    )
                    continue
                if outgoing is None:
                    continue
                if not self._write_server(outgoing):
                    break
        except (OSError, ValueError):
            pass
        finally:
            self.client_done.set()
            try:
                if self.proc.stdin is not None:
                    self.proc.stdin.close()
            except (BrokenPipeError, OSError, ValueError):
                pass

    # --------------------------------------------------------- server lines
    def process_server_line(self, raw_line: bytes) -> bytes | None:
        """Inspect one server line; return bytes to forward or ``None``."""
        if not raw_line.strip():
            return None
        try:
            message = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            if self.mask_results:
                self._send_error(None, _INTERNAL_CODE, "leaktrace tool guard error")
                return None
            return raw_line
        if not isinstance(message, dict):
            if self.mask_results:
                self._send_error(None, _INTERNAL_CODE, "leaktrace tool guard error")
                return None
            return raw_line
        if "method" in message or "id" not in message:
            return raw_line
        key = _id_key(message.get("id"))
        with self._pending_lock:
            pending = self._pending.pop(key, None)
        if pending is None and not self.mask_results:
            return raw_line
        request_id = message.get("id")
        has_result = "result" in message and "error" not in message
        has_error = "error" in message and "result" not in message
        if not has_result and not has_error:
            if self.mask_results:
                self._send_error(
                    request_id, _INTERNAL_CODE, "leaktrace tool guard error"
                )
                return None
            return raw_line
        payload_key = "result" if has_result else "error"
        mask_tool_name: str | None = None
        try:
            if pending is not None:
                mask_tool_name, arguments = pending
                if has_result:
                    self.guard.observe_tool_result(
                        mask_tool_name,
                        arguments,
                        message["result"],
                        call_id=_call_id_from_request_id(request_id),
                        cwd=None,
                    )
            if self.mask_results:
                masked_payload, changed = self.guard.mask_tool_result(
                    message[payload_key], tool_name=mask_tool_name
                )
            else:
                masked_payload, changed = message[payload_key], False
        except Exception:
            self._send_error(request_id, _INTERNAL_CODE, "leaktrace tool guard error")
            return None
        if not changed:
            return raw_line
        updated = dict(message)
        updated[payload_key] = masked_payload
        try:
            return _encode_message(updated)
        except (TypeError, ValueError, RecursionError):
            self._send_error(request_id, _INTERNAL_CODE, "leaktrace tool guard error")
            return None

    def pump_server(self) -> None:
        if self.proc.stdout is None:
            return
        try:
            while True:
                raw_line, oversize, eof = _read_limited_line(
                    self.proc.stdout, MAX_RPC_MESSAGE_BYTES
                )
                if eof:
                    break
                if oversize:
                    continue
                try:
                    outgoing = self.process_server_line(raw_line)
                except Exception:
                    continue
                if outgoing is None:
                    continue
                if not self._write_client(outgoing):
                    break
        except (OSError, ValueError):
            pass


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.terminate()
    except OSError:
        pass


def _stop_child(proc: subprocess.Popen[bytes]) -> None:
    _terminate(proc)
    try:
        proc.wait(timeout=_SHUTDOWN_GRACE)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=_SHUTDOWN_GRACE)
    except subprocess.TimeoutExpired:
        pass


def _wait_for_child(
    proc: subprocess.Popen[bytes], client_done: threading.Event
) -> int:
    while True:
        try:
            return int(proc.wait(timeout=_WAIT_SLICE))
        except subprocess.TimeoutExpired:
            if not client_done.is_set():
                continue
        try:
            return int(proc.wait(timeout=_SHUTDOWN_GRACE))
        except subprocess.TimeoutExpired:
            _terminate(proc)
            try:
                return int(proc.wait(timeout=_SHUTDOWN_GRACE))
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                return int(proc.wait())


def run_mcp_proxy(
    argv: Sequence[str],
    *,
    root: str | Path | None = None,
    mask_results: bool = False,
    block_sensitive_reads: bool = False,
    monitor: bool = False,
) -> int:
    """Run ``argv`` behind the live tool guard and return its exit code."""
    command = [str(part) for part in argv]
    if not command:
        raise LeakTraceError("MCP server command is required")
    guard = ToolGuard(source="mcp", root=root)
    try:
        guard.prepare()
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                shell=False,
            )
        except (OSError, ValueError) as exc:
            raise LeakTraceError(
                f"Cannot start MCP server: {type(exc).__name__}"
            ) from exc
        proxy = _Proxy(
            guard,
            proc,
            sys.stdin.buffer,
            sys.stdout.buffer,
            mask_results=mask_results,
            block_sensitive_reads=block_sensitive_reads,
            monitor=monitor,
        )
        client_thread = threading.Thread(
            target=proxy.pump_client,
            name="leaktrace-mcp-client",
            daemon=True,
        )
        server_thread = threading.Thread(
            target=proxy.pump_server,
            name="leaktrace-mcp-server",
            daemon=True,
        )
        server_thread.start()
        client_thread.start()
        try:
            returncode = _wait_for_child(proc, proxy.client_done)
        except KeyboardInterrupt:
            _stop_child(proc)
            raise
        finally:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except (BrokenPipeError, OSError, ValueError):
                pass
            server_thread.join(timeout=_SHUTDOWN_GRACE)
        return 1 if returncode < 0 else int(returncode)
    finally:
        guard.close()
