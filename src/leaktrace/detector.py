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
from urllib.parse import unquote

from pydantic import SecretStr

from .config import DetectionSettings
from .models import SecretCandidate, SecretType

__all__ = ["Detector", "is_placeholder", "is_ignored_entropy_token", "shannon_entropy"]

# --------------------------------------------------------------------------
# Token helpers
# --------------------------------------------------------------------------

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_ENTROPY_PATTERN = (
    r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{%d,}(?![A-Za-z0-9+/_=-])"
)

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
_PLACEHOLDER_MARKERS = ("<", ">", "${", "{{", "<%", "%(", "xxxx", "****")
_PLACEHOLDER_ONLY_RE = re.compile(r"[*xX._\-]+")


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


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
    if _PLACEHOLDER_ONLY_RE.fullmatch(lowered):
        return True
    return False


def is_ignored_entropy_token(token: str) -> bool:
    """Filter UUIDs, hex-only digests (Git SHAs), and non-secret shapes."""
    if _UUID_RE.fullmatch(token):
        return True
    if _HEX_ONLY_RE.fullmatch(token):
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

# Token boundaries reject adjacent [A-Za-z0-9_-] characters.
_B_L = r"(?<![A-Za-z0-9_-])"
_B_R = r"(?![A-Za-z0-9_-])"

_ANTHROPIC_RE = re.compile(
    _B_L + r"sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}" + _B_R
)
_OPENAI_RE = re.compile(
    _B_L + r"sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}" + _B_R
)
_AWS_KEY_ID_RE = re.compile(
    _B_L + r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}" + _B_R
)
_AWS_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])aws_secret_access_key(?![A-Za-z0-9_-])\s*[:=]\s*"
    r"[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])[\"']?"
)
_GITHUB_RE = re.compile(
    _B_L
    + r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})"
    + _B_R
)
_STRIPE_RE = re.compile(
    _B_L + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}" + _B_R
)
_SLACK_TOKEN_RE = re.compile(_B_L + r"xox[baprs]-[A-Za-z0-9-]{10,}" + _B_R)
_SLACK_WEBHOOK_RE = re.compile(
    _B_L
    + r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/"
    + r"[A-Za-z0-9]{16,}"
    + _B_R
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?"
    r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"
)
_PGP_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?"
    r"-----END PGP PRIVATE KEY BLOCK-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
)
_JWT_RE = re.compile(
    _B_L + r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*" + _B_R
)

# The quantifier lower bound is the smallest legal generic_min_length (6).
# _generic_candidates enforces the configured minimum after matching.
_GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_.-])
    [A-Za-z0-9_.-]*
    (?:password|passwd|pwd|client[_-]?secret|secret[_-]?key|api[_-]?key|
       access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|token|secret)
    \s*[:=]\s*
    (?:
        "(?P<dq>[^"\n]{6,})"
        | '(?P<sq>[^'\n]{6,})'
        | (?P<bare>[A-Za-z0-9+/=_.\-]{6,})
    )
    """
)

_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])(?P<blob>[A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/_=-])"
)
_HEX_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?P<blob>(?:[0-9A-Fa-f]{2}){8,})(?![0-9A-Fa-f])"
)

_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+")
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*(?P<url>https?://[^\s)]+)")
_HTML_IMAGE_RE = re.compile(
    r"(?i)<img\b[^>]*?\bsrc\s*=\s*[\"'](?P<url>https?://[^\"']+)[\"']"
)

_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:password|passwd|pwd|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|auth|credential|session|sig|signature)"
    r"(?![a-z0-9])"
)


@dataclass(frozen=True)
class _Signature:
    name: str
    secret_type: str
    pattern: re.Pattern[str]
    group: int | str
    confidence: float


_SIGNATURES: tuple[_Signature, ...] = (
    _Signature(
        "anthropic_api_key", SecretType.ANTHROPIC_API_KEY.value, _ANTHROPIC_RE, 0, 0.99
    ),
    _Signature(
        "openai_api_key", SecretType.OPENAI_API_KEY.value, _OPENAI_RE, 0, 0.99
    ),
    _Signature(
        "aws_access_key_id",
        SecretType.AWS_ACCESS_KEY_ID.value,
        _AWS_KEY_ID_RE,
        0,
        0.98,
    ),
    _Signature(
        "aws_secret_access_key",
        SecretType.AWS_SECRET_ACCESS_KEY.value,
        _AWS_SECRET_RE,
        1,
        0.98,
    ),
    _Signature("github_token", SecretType.GITHUB_TOKEN.value, _GITHUB_RE, 0, 0.98),
    _Signature(
        "stripe_api_key", SecretType.STRIPE_API_KEY.value, _STRIPE_RE, 0, 0.98
    ),
    _Signature(
        "slack_webhook_url",
        SecretType.SLACK_WEBHOOK_URL.value,
        _SLACK_WEBHOOK_RE,
        0,
        0.96,
    ),
    _Signature(
        "slack_token", SecretType.SLACK_TOKEN.value, _SLACK_TOKEN_RE, 0, 0.97
    ),
    _Signature(
        "private_key_block",
        SecretType.PRIVATE_KEY.value,
        _PRIVATE_KEY_BLOCK_RE,
        0,
        0.99,
    ),
    _Signature(
        "pgp_private_key_block",
        SecretType.PRIVATE_KEY.value,
        _PGP_PRIVATE_KEY_BLOCK_RE,
        0,
        0.99,
    ),
    _Signature(
        "private_key_header",
        SecretType.PRIVATE_KEY.value,
        _PRIVATE_KEY_HEADER_RE,
        0,
        0.90,
    ),
    _Signature("jwt", SecretType.JWT.value, _JWT_RE, 0, 0.95),
)

_RECOGNISED_SIGNATURES = frozenset(signature.name for signature in _SIGNATURES)


@dataclass
class _Budget:
    decodes: int
    url_values: int


class Detector:
    """Offline deterministic detector."""

    def __init__(self, settings: DetectionSettings | None = None) -> None:
        self.settings = settings or DetectionSettings()
        self._entropy_re = re.compile(
            _ENTROPY_PATTERN % self.settings.entropy_min_length
        )
        self._max_depth = int(self.settings.max_decode_depth)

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
        use_decoders = bool(include_decoders and self.settings.enable_decoders)
        use_url = bool(include_url and self.settings.enable_url_inspector)
        budget = _Budget(
            decodes=int(self.settings.max_decodes) if use_decoders else 0,
            url_values=500 if use_url else 0,
        )
        candidates = self._scan_plain(
            text,
            depth=0,
            budget=budget,
            include_entropy=bool(include_entropy),
            include_decoders=use_decoders,
            include_url=use_url,
        )
        return self._dedupe(candidates)

    def redact(self, text: str) -> str:
        """Mask detected secrets in free text (used to sanitize third-party text)."""
        candidates = self.detect(text)
        if not candidates:
            return text
        parts: list[str] = []
        last = 0
        for candidate in candidates:
            if candidate.start < last:
                continue
            parts.append(text[last : candidate.start])
            parts.append(candidate.masked_preview)
            last = candidate.end
        parts.append(text[last:])
        return "".join(parts)

    # --------------------------------------------------------------- internals
    def _scan_plain(
        self,
        text: str,
        *,
        depth: int,
        budget: _Budget,
        include_entropy: bool,
        include_decoders: bool,
        include_url: bool,
    ) -> list[SecretCandidate]:
        if not text:
            return []
        candidates: list[SecretCandidate] = []
        candidates.extend(self._signature_candidates(text))
        candidates.extend(self._generic_candidates(text))
        if include_entropy:
            candidates.extend(self._entropy_candidates(text, candidates))
        if include_decoders and depth < self._max_depth:
            candidates.extend(
                self._decoded_candidates(
                    text,
                    depth,
                    budget,
                    include_entropy=include_entropy,
                    include_decoders=include_decoders,
                    include_url=include_url,
                )
            )
        if include_url and (depth == 0 or depth < self._max_depth):
            candidates.extend(
                self._url_candidates(
                    text,
                    depth,
                    budget,
                    include_entropy=include_entropy,
                    include_decoders=include_decoders,
                    include_url=include_url,
                )
            )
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
            if match.group("dq") is not None:
                group_name = "dq"
            elif match.group("sq") is not None:
                group_name = "sq"
            else:
                group_name = "bare"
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
        existing_spans = [(item.start, item.end) for item in existing]
        found: list[SecretCandidate] = []
        for match in self._entropy_re.finditer(text):
            token = match.group(0)
            start, end = match.span()
            if is_placeholder(token):
                continue
            if is_ignored_entropy_token(token):
                continue
            if any(
                start < ex_end and end > ex_start
                for ex_start, ex_end in existing_spans
            ):
                continue
            if shannon_entropy(token) > self.settings.entropy_threshold:
                found.append(
                    SecretCandidate(
                        secret_type=SecretType.HIGH_ENTROPY_SECRET.value,
                        raw_value=SecretStr(token),
                        start=start,
                        end=end,
                        confidence=0.75,
                        detector="entropy",
                        signature="high_entropy_secret",
                    )
                )
        return found

    # --------------------------------------------------------------- decoders
    def _decoded_candidates(
        self,
        text: str,
        depth: int,
        budget: _Budget,
        *,
        include_entropy: bool,
        include_decoders: bool,
        include_url: bool,
    ) -> list[SecretCandidate]:
        found: list[SecretCandidate] = []
        seen_spans: set[tuple[int, int]] = set()
        for layer, pattern in (("base64", _B64_RE), ("hex", _HEX_RE)):
            for match in pattern.finditer(text):
                start, end = match.span("blob")
                if (start, end) in seen_spans:
                    continue
                if layer == "base64" and end - start > 2_000_000:
                    continue
                if budget.decodes <= 0:
                    return found
                # Every decode attempt, successful or not, consumes the shared budget.
                budget.decodes -= 1
                decided = self._try_decode(match.group("blob"), layer)
                if decided is None:
                    continue
                seen_spans.add((start, end))
                inner = self._scan_plain(
                    decided,
                    depth=depth + 1,
                    budget=budget,
                    include_entropy=include_entropy,
                    include_decoders=include_decoders,
                    include_url=include_url,
                )
                for candidate in inner:
                    found.append(
                        self._wrap_decoded(candidate, start, end, layer)
                    )
        return found

    @staticmethod
    def _try_decode(blob: str, layer: str) -> str | None:
        if layer == "base64" and len(blob) > 2_000_000:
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
    def _url_candidates(
        self,
        text: str,
        depth: int,
        budget: _Budget,
        *,
        include_entropy: bool,
        include_decoders: bool,
        include_url: bool,
    ) -> list[SecretCandidate]:
        found: list[SecretCandidate] = []
        md_spans = [(m.start("url"), m.end("url")) for m in _MD_IMAGE_RE.finditer(text)]
        html_spans = [
            (m.start("url"), m.end("url")) for m in _HTML_IMAGE_RE.finditer(text)
        ]
        flags = {
            "include_entropy": include_entropy,
            "include_decoders": include_decoders,
            "include_url": include_url,
        }
        for match in _URL_RE.finditer(text):
            if budget.url_values <= 0:
                break
            start = match.start()
            url = match.group(0).rstrip(".,;:")
            if len(url) < 10:
                continue
            if any(md_start <= start < md_end for md_start, md_end in md_spans):
                context = "markdown_image"
            elif any(
                html_start <= start < html_end for html_start, html_end in html_spans
            ):
                context = "html_image"
            else:
                context = "url"

            # Query string values
            q_index = url.find("?")
            if q_index != -1:
                frag_index = url.find("#", q_index)
                query_end = frag_index if frag_index != -1 else len(url)
                query = url[q_index + 1 : query_end]
                pair_offset = 0
                for pair in query.split("&"):
                    if pair:
                        if "=" in pair:
                            raw_key, raw_value = pair.split("=", 1)
                            value_offset = pair_offset + len(raw_key) + 1
                        else:
                            raw_key, raw_value = "", pair
                            value_offset = pair_offset
                        if raw_value:
                            if budget.url_values <= 0:
                                break
                            budget.url_values -= 1
                            raw_start = start + q_index + 1 + value_offset
                            raw_end = raw_start + len(raw_value)
                            found.extend(
                                self._inspect_url_value(
                                    unquote(raw_value),
                                    raw_span=(raw_start, raw_end),
                                    param_name=unquote(raw_key),
                                    context=context,
                                    kind="url_query",
                                    depth=depth,
                                    budget=budget,
                                    **flags,
                                )
                            )
                    pair_offset += len(pair) + 1
                if budget.url_values <= 0:
                    return found

            # Non-empty path segments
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
                            if budget.url_values <= 0:
                                return found
                            budget.url_values -= 1
                            raw_start = start + path_start + segment_offset
                            raw_end = raw_start + len(segment)
                            found.extend(
                                self._inspect_url_value(
                                    unquote(segment),
                                    raw_span=(raw_start, raw_end),
                                    param_name="",
                                    context=context,
                                    kind="url_path",
                                    depth=depth,
                                    budget=budget,
                                    **flags,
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
        include_entropy: bool,
        include_decoders: bool,
        include_url: bool,
    ) -> list[SecretCandidate]:
        if not value:
            return []
        found: list[SecretCandidate] = []
        minimum = self.settings.generic_min_length
        if (
            param_name
            and _SENSITIVE_PARAM_RE.search(param_name)
            and len(value) >= minimum
            and not is_placeholder(value)
        ):
            found.append(
                SecretCandidate(
                    secret_type=SecretType.GENERIC_SECRET.value,
                    raw_value=SecretStr(value),
                    start=raw_span[0],
                    end=raw_span[1],
                    confidence=0.90,
                    detector="url",
                    signature="sensitive_query_param",
                    encoding=kind,
                    context=context,
                )
            )
        inner = self._scan_plain(
            value,
            depth=depth + 1,
            budget=budget,
            include_entropy=include_entropy,
            include_decoders=include_decoders,
            include_url=include_url,
        )
        for candidate in inner:
            found.append(
                self._wrap_url(candidate, raw_span[0], raw_span[1], kind, context)
            )
        return found

    # ---------------------------------------------------------------- wrapping
    @staticmethod
    def _decoded_confidence(inner_confidence: float) -> float:
        return min(0.99, max(0.86, inner_confidence * 0.98))

    @classmethod
    def _make_wrapped(
        cls,
        inner: SecretCandidate,
        *,
        start: int,
        end: int,
        detector: str,
        encoding: str,
        context: str | None,
    ) -> SecretCandidate:
        return SecretCandidate(
            secret_type=inner.secret_type,
            raw_value=SecretStr(inner.raw),
            start=start,
            end=end,
            confidence=cls._decoded_confidence(inner.confidence),
            detector=detector,
            signature=inner.signature,
            encoding=encoding,
            context=context,
        )

    @classmethod
    def _wrap_decoded(
        cls,
        inner: SecretCandidate,
        start: int,
        end: int,
        layer: str,
    ) -> SecretCandidate:
        encoding = f"{layer}>{inner.encoding}" if inner.encoding else layer
        return cls._make_wrapped(
            inner,
            start=start,
            end=end,
            detector=layer,
            encoding=encoding,
            context=inner.context,
        )

    @classmethod
    def _wrap_url(
        cls,
        inner: SecretCandidate,
        start: int,
        end: int,
        kind: str,
        context: str,
    ) -> SecretCandidate:
        encoding = f"{inner.encoding}>{kind}" if inner.encoding else kind
        return cls._make_wrapped(
            inner,
            start=start,
            end=end,
            detector="url",
            encoding=encoding,
            context=context,
        )

    @staticmethod
    def _priority(candidate: SecretCandidate) -> int:
        if candidate.detector in {"base64", "hex"}:
            return 95
        if candidate.detector == "url":
            if candidate.signature in _RECOGNISED_SIGNATURES:
                return 88
            return 70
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
            if any(
                candidate.start < other.end and candidate.end > other.start
                for other in accepted
            ):
                continue
            accepted.append(candidate)
        accepted.sort(key=lambda item: (item.start, item.end, item.secret_type))
        return accepted
