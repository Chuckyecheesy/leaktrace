"""Deterministic secret detection engine.

Combines high-confidence signatures, Shannon entropy, generic assignments,
recursive Base64/Hex decoding and URL query/path inspection. The engine is
offline and does not touch the network.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import unquote, unquote_plus

from pydantic import SecretStr

from .config import DetectionSettings
from .models import SecretCandidate, SecretType

# --------------------------------------------------------------------------
# Token helpers
# --------------------------------------------------------------------------

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_ENTROPY_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{%d,}(?![A-Za-z0-9+/_=-])")

_PLACEHOLDER_EXACT = {
    "changeme",
    "change_me",
    "change-me",
    "password",
    "passwd",
    "secret",
    "token",
    "example",
    "placeholder",
    "redacted",
    "null",
    "none",
    "true",
    "false",
    "undefined",
    "dummy",
    "test",
    "sample",
    "your_password",
    "your_secret",
    "your_api_key",
    "your-api-key",
    "your_token",
    "password123",
}
_PLACEHOLDER_PREFIXES = (
    "your_",
    "your-",
    "example",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "replace_me",
    "replace-me",
    "insert_",
    "dummy",
    "sample",
    "redacted",
    "os.",
    "process.env",
    "env.",
    "getenv",
    "getpass.",
    "config.",
    "settings.",
    "secrets.",
    "vault.",
    "secretsmanager.",
    "system.getenv",
    "environment.",
)
_PLACEHOLDER_MARKERS = ("<", ">", "${", "{{", "<%", "%(", "your_", "your-", "xxxx", "****")


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return True
    if lowered in _PLACEHOLDER_EXACT:
        return True
    if lowered.startswith(_PLACEHOLDER_PREFIXES):
        return True
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    if re.fullmatch(r"[*xX._\-]+", lowered):
        return True
    return False


def is_ignored_entropy_token(token: str) -> bool:
    """Filter Git SHAs and standard UUIDs (plus low-signal candidates)."""
    if _UUID_RE.fullmatch(token):
        return True
    if _HEX_ONLY_RE.fullmatch(token):
        # Git abbreviated/full SHAs and other hex digests; hex secrets are
        # handled by the dedicated hex decoder instead.
        return True
    if not any(ch.isdigit() for ch in token):
        return True
    if not any(ch.isalpha() for ch in token):
        return True
    return False


def _is_printable_text(text: str) -> bool:
    return all(ch.isprintable() or ch in "\r\n\t" for ch in text)


# --------------------------------------------------------------------------
# Regex signatures
# --------------------------------------------------------------------------

_FLAGS = re.IGNORECASE | re.MULTILINE

_OPENAI_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
)
_ANTHROPIC_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
)
_AWS_KEY_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}(?![A-Za-z0-9])"
)
_AWS_SECRET_RE = re.compile(
    r"(?i)\baws_secret_access_key\b\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"
)
_GITHUB_CLASSIC_RE = re.compile(r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}(?![A-Za-z0-9_])")
_GITHUB_PAT_RE = re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])")
_STRIPE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])"
)
_SLACK_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])")
_SLACK_WEBHOOK_RE = re.compile(
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"
)
_PGP_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])"
)

_GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_.-])
    [A-Za-z0-9_.-]*
    (?:password|passwd|pwd|client[_-]?secret|secret[_-]?key|api[_-]?key|
       access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|token|secret)
    \s*[:=]\s*
    (?:
        "(?P<dq>[^"\n]{8,})"
        | '(?P<sq>[^'\n]{8,})'
        | (?P<bare>[A-Za-z0-9+/=_.\-]{8,})
    )
    """
)

_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])(?P<blob>[A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/_=-])"
)
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?P<blob>[0-9A-Fa-f]{16,})(?![0-9A-Fa-f])")

_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+")
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*(?P<url>https?://[^\s)]+)")
_HTML_IMAGE_RE = re.compile(r"(?i)<img\b[^>]*?\bsrc\s*=\s*[\"'](?P<url>https?://[^\"']+)[\"']")

_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|auth|credential|session|sig|signature)"
)


@dataclass(frozen=True)
class _Signature:
    name: str
    secret_type: str
    pattern: re.Pattern[str]
    group: int | str
    confidence: float


_SIGNATURES: tuple[_Signature, ...] = (
    _Signature("anthropic_api_key", SecretType.ANTHROPIC_API_KEY.value, _ANTHROPIC_RE, 0, 0.99),
    _Signature("openai_api_key", SecretType.OPENAI_API_KEY.value, _OPENAI_RE, 0, 0.99),
    _Signature("aws_access_key_id", SecretType.AWS_ACCESS_KEY_ID.value, _AWS_KEY_ID_RE, 0, 0.98),
    _Signature("aws_secret_access_key", SecretType.AWS_SECRET_ACCESS_KEY.value, _AWS_SECRET_RE, 1, 0.98),
    _Signature("github_token", SecretType.GITHUB_TOKEN.value, _GITHUB_CLASSIC_RE, 0, 0.98),
    _Signature("github_pat", SecretType.GITHUB_TOKEN.value, _GITHUB_PAT_RE, 0, 0.98),
    _Signature("stripe_api_key", SecretType.STRIPE_API_KEY.value, _STRIPE_RE, 0, 0.98),
    _Signature("slack_webhook_url", SecretType.SLACK_WEBHOOK_URL.value, _SLACK_WEBHOOK_RE, 0, 0.96),
    _Signature("slack_token", SecretType.SLACK_TOKEN.value, _SLACK_TOKEN_RE, 0, 0.97),
    _Signature("private_key_block", SecretType.PRIVATE_KEY.value, _PRIVATE_KEY_BLOCK_RE, 0, 0.99),
    _Signature("pgp_private_key_block", SecretType.PRIVATE_KEY.value, _PGP_PRIVATE_KEY_BLOCK_RE, 0, 0.99),
    _Signature("private_key_header", SecretType.PRIVATE_KEY.value, _PRIVATE_KEY_HEADER_RE, 0, 0.9),
    _Signature("jwt", SecretType.JWT.value, _JWT_RE, 0, 0.95),
)


@dataclass
class _Budget:
    decodes: int
    url_values: int


class Detector:
    """Offline deterministic detector."""

    def __init__(self, settings: DetectionSettings | None = None) -> None:
        self.settings = settings or DetectionSettings()

    # ------------------------------------------------------------------ public
    def detect(
        self,
        text: str,
        *,
        include_entropy: bool = True,
        include_decoders: bool = True,
        include_url: bool = True,
    ) -> list[SecretCandidate]:
        if not text:
            return []
        budget = _Budget(
            decodes=self.settings.max_decodes if include_decoders else 0,
            url_values=500 if include_url else 0,
        )
        candidates = self._scan_plain(
            text,
            depth=0,
            budget=budget,
            include_generic=True,
            include_entropy=include_entropy,
            include_decoders=include_decoders,
            include_url=include_url,
        )
        return self._dedupe(candidates)

    def redact(self, text: str) -> str:
        """Mask detected secrets in free text (used for third-party explanations)."""
        findings = self.detect(text)
        if not findings:
            return text
        result = text
        for candidate in sorted(findings, key=lambda item: item.start, reverse=True):
            if 0 <= candidate.start < candidate.end <= len(result):
                result = result[: candidate.start] + candidate.masked_preview + result[candidate.end :]
        return result

    # --------------------------------------------------------------- internals
    def _scan_plain(
        self,
        text: str,
        *,
        depth: int,
        budget: _Budget,
        include_generic: bool,
        include_entropy: bool,
        include_decoders: bool,
        include_url: bool,
    ) -> list[SecretCandidate]:
        if not text:
            return []
        candidates: list[SecretCandidate] = []
        candidates.extend(self._signature_candidates(text))
        if include_generic:
            candidates.extend(self._generic_candidates(text))

        if include_entropy:
            candidates.extend(self._entropy_candidates(text, candidates))

        if include_decoders and depth < self.settings.max_decode_depth:
            candidates.extend(self._decoded_candidates(text, depth, budget))
        if include_url and depth < self.settings.max_decode_depth:
            candidates.extend(self._url_candidates(text, depth, budget))
        return self._dedupe(candidates)

    def _signature_candidates(self, text: str) -> list[SecretCandidate]:
        found: list[SecretCandidate] = []
        for signature in _SIGNATURES:
            for match in signature.pattern.finditer(text):
                start, end = match.span(signature.group)
                raw = match.group(signature.group)
                if not raw:
                    continue
                found.append(
                    SecretCandidate(
                        secret_type=signature.secret_type,
                        raw_value=SecretStr(raw),
                        start=start,
                        end=end,
                        confidence=signature.confidence,
                        detector="regex",
                        signature=signature.name,
                    )
                )
        return found

    def _generic_candidates(self, text: str) -> list[SecretCandidate]:
        found: list[SecretCandidate] = []
        minimum = self.settings.generic_min_length
        for match in _GENERIC_ASSIGNMENT_RE.finditer(text):
            group_name = "dq" if match.group("dq") is not None else "sq" if match.group("sq") is not None else "bare"
            raw = match.group(group_name)
            if raw is None or len(raw) < minimum or is_placeholder(raw):
                continue
            start, end = match.span(group_name)
            found.append(
                SecretCandidate(
                    secret_type=SecretType.GENERIC_SECRET.value,
                    raw_value=SecretStr(raw),
                    start=start,
                    end=end,
                    confidence=0.88,
                    detector="regex",
                    signature="generic_assignment",
                )
            )
        return found

    def _entropy_candidates(
        self, text: str, existing: Iterable[SecretCandidate]
    ) -> list[SecretCandidate]:
        pattern = re.compile(_ENTROPY_TOKEN_RE.pattern % self.settings.entropy_min_length)
        existing_spans = [(item.start, item.end) for item in existing]
        found: list[SecretCandidate] = []
        for match in pattern.finditer(text):
            token = match.group(0)
            start, end = match.span()
            if is_ignored_entropy_token(token):
                continue
            if any(start < ex_end and end > ex_start for ex_start, ex_end in existing_spans):
                continue
            entropy = shannon_entropy(token)
            if entropy > self.settings.entropy_threshold:
                found.append(
                    SecretCandidate(
                        secret_type=SecretType.HIGH_ENTROPY_SECRET.value,
                        raw_value=SecretStr(token),
                        start=start,
                        end=end,
                        confidence=0.75,
                        detector="entropy",
                        signature="shannon_entropy",
                    )
                )
        return found

    # --------------------------------------------------------------- decoders
    def _decoded_candidates(self, text: str, depth: int, budget: _Budget) -> list[SecretCandidate]:
        found: list[SecretCandidate] = []
        seen_spans: set[tuple[int, int]] = set()
        for layer, pattern in (("base64", _B64_RE), ("hex", _HEX_RE)):
            for match in pattern.finditer(text):
                start, end = match.span("blob")
                if (start, end) in seen_spans:
                    continue
                blob = match.group("blob")
                decoded = self._try_decode(blob, layer)
                if decoded is None:
                    continue
                if budget.decodes <= 0:
                    return found
                seen_spans.add((start, end))
                budget.decodes -= 1
                inner = self._scan_plain(
                    decoded,
                    depth=depth + 1,
                    budget=budget,
                    include_generic=True,
                    include_entropy=True,
                    include_decoders=True,
                    include_url=depth + 1 < self.settings.max_decode_depth,
                )
                for candidate in inner:
                    found.append(self._wrap_candidate(candidate, start, end, layer, layer))
        return found

    @staticmethod
    def _try_decode(blob: str, layer: str) -> str | None:
        if len(blob) > 2_000_000:
            return None
        try:
            if layer == "base64":
                if len(blob) % 4 == 1:
                    return None
                padded = blob + "=" * ((-len(blob)) % 4)
                data = base64.b64decode(
                    padded.encode("ascii"), altchars=b"-_", validate=True
                )
            else:
                if len(blob) % 2 != 0:
                    return None
                data = bytes.fromhex(blob)
            if len(data) < 6:
                return None
            decoded = data.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return None
        if not decoded or not _is_printable_text(decoded):
            return None
        return decoded

    # -------------------------------------------------------------------- URLs
    def _url_candidates(self, text: str, depth: int, budget: _Budget) -> list[SecretCandidate]:
        found: list[SecretCandidate] = []
        md_spans = [(m.start("url"), m.end("url")) for m in _MD_IMAGE_RE.finditer(text)]
        html_spans = [(m.start("url"), m.end("url")) for m in _HTML_IMAGE_RE.finditer(text)]
        for match in _URL_RE.finditer(text):
            if budget.url_values <= 0:
                break
            start, end = match.span()
            url = match.group(0).rstrip(".,;:")
            end = start + len(url)
            if len(url) < 10:
                continue
            if any(start >= md_start and start < md_end for md_start, md_end in md_spans):
                context = "markdown_image"
            elif any(start >= html_start and start < html_end for html_start, html_end in html_spans):
                context = "html_image"
            else:
                context = "url"

            # Query string
            q_index = url.find("?")
            if q_index != -1:
                frag_index = url.find("#", q_index)
                query_end = frag_index if frag_index != -1 else len(url)
                query = url[q_index + 1 : query_end]
                pair_offset = 0
                for pair in query.split("&"):
                    budget.url_values -= 1
                    if budget.url_values <= 0:
                        break
                    if "=" in pair:
                        raw_key, raw_value = pair.split("=", 1)
                        value_offset = pair_offset + len(raw_key) + 1
                    else:
                        raw_key, raw_value = "", pair
                        value_offset = pair_offset
                    raw_span = (start + q_index + 1 + value_offset, start + q_index + 1 + value_offset + len(raw_value))
                    decoded_value = unquote_plus(raw_value)
                    key = unquote_plus(raw_key)
                    found.extend(
                        self._inspect_url_value(
                            decoded_value,
                            raw_span=raw_span,
                            param_name=key,
                            context=context,
                            kind="url_query",
                            depth=depth,
                            budget=budget,
                        )
                    )
                    pair_offset += len(pair) + 1

            # Path segments
            scheme_end = url.find("://")
            if scheme_end != -1:
                host_start = scheme_end + 3
                path_start = url.find("/", host_start)
                if path_start != -1:
                    path_end = len(url)
                    for marker in ("?", "#"):
                        marker_index = url.find(marker, path_start)
                        if marker_index != -1:
                            path_end = min(path_end, marker_index)
                    path = url[path_start:path_end]
                    segment_offset = 1
                    for segment in path.split("/")[1:]:
                        if segment:
                            budget.url_values -= 1
                            if budget.url_values <= 0:
                                break
                            raw_span = (
                                start + path_start + segment_offset,
                                start + path_start + segment_offset + len(segment),
                            )
                            found.extend(
                                self._inspect_url_value(
                                    unquote(segment),
                                    raw_span=raw_span,
                                    param_name="",
                                    context=context,
                                    kind="url_path",
                                    depth=depth,
                                    budget=budget,
                                )
                            )
                        segment_offset += len(segment) + 1
        return found

    def _inspect_url_value(
        self,
        value: str,
        *,
        raw_span: tuple[int, int],
        param_name: str,
        context: str,
        kind: str,
        depth: int,
        budget: _Budget,
    ) -> list[SecretCandidate]:
        if not value:
            return []
        found: list[SecretCandidate] = []
        sensitive_name = bool(param_name and _SENSITIVE_PARAM_RE.search(param_name))
        minimum = self.settings.generic_min_length
        if sensitive_name and len(value) >= minimum and not is_placeholder(value):
            found.append(
                SecretCandidate(
                    secret_type=SecretType.GENERIC_SECRET.value,
                    raw_value=SecretStr(value),
                    start=raw_span[0],
                    end=raw_span[1],
                    confidence=0.9,
                    detector="url",
                    signature="sensitive_query_param",
                    encoding=kind,
                    context=context,
                )
            )
        if len(value) < minimum:
            return found
        inner = self._scan_plain(
            value,
            depth=depth + 1,
            budget=budget,
            include_generic=True,
            include_entropy=True,
            include_decoders=True,
            include_url=(kind == "url_query" and depth + 1 < self.settings.max_decode_depth),
        )
        for candidate in inner:
            found.append(self._wrap_candidate(candidate, raw_span[0], raw_span[1], "url", kind, context=context))
        return found

    # ---------------------------------------------------------------- wrapping
    @staticmethod
    def _wrap_candidate(
        inner: SecretCandidate,
        start: int,
        end: int,
        detector: str,
        layer: str,
        *,
        context: str | None = None,
    ) -> SecretCandidate:
        encoding = f"{layer}>{inner.encoding}" if inner.encoding else layer
        return SecretCandidate(
            secret_type=inner.secret_type,
            raw_value=SecretStr(inner.raw),
            start=start,
            end=end,
            confidence=min(0.99, max(0.86, inner.confidence * 0.98)),
            detector=detector,
            signature=inner.signature,
            encoding=encoding,
            context=context if context is not None else inner.context,
        )

    @staticmethod
    def _priority(candidate: SecretCandidate) -> int:
        if candidate.detector in {"base64", "hex"}:
            return 95
        if candidate.detector == "url":
            if candidate.signature in {None, "sensitive_query_param", "generic_assignment"}:
                return 70
            return 88
        if candidate.detector == "regex":
            if candidate.signature == "generic_assignment":
                return 40
            return 85
        if candidate.detector == "entropy":
            return 50
        return 60

    def _dedupe(self, candidates: list[SecretCandidate]) -> list[SecretCandidate]:
        ranked = sorted(
            candidates,
            key=lambda item: (
                -self._priority(item),
                -(item.end - item.start),
                -item.confidence,
                item.start,
            ),
        )
        accepted: list[SecretCandidate] = []
        for candidate in ranked:
            if any(candidate.start < other.end and candidate.end > other.start for other in accepted):
                continue
            accepted.append(candidate)
        accepted.sort(key=lambda item: (item.start, item.end, item.secret_type))
        return accepted
