from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import leaktrace.memory_store as memory_module
from leaktrace.detector import Detector
from leaktrace.errors import SemanticUnavailableError
from leaktrace.forensics import (
    SEMANTIC_MASKED_VALUE,
    attach_file_access,
    build_findings,
    env_origin_file_path,
    monitor_finding_hash,
    normalize_workspace_path,
    offset_to_position,
    remediation_for,
    semantic_findings_for_text,
    semantic_to_finding,
    sort_findings,
)
from leaktrace.memory_store import ProvenanceMemory
from leaktrace.models import (
    ForensicFinding,
    MatchKind,
    OriginTrace,
    SemanticFinding,
    SemanticResult,
    SemanticStatus,
)
from leaktrace.semantic import SemanticGuard

KEY = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
OTHER_KEY = "sk-proj-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"
LONG_SECRET = "Zt9Qw3Er8Ty2Ui7Op4As6Df1Gh5Jk0LmNp2Rs5Tu8VwXa7Bc"
MASKED = KEY[:4] + "****" + KEY[-4:]
LONG_MASKED = LONG_SECRET[:4] + "****" + LONG_SECRET[-4:]

FIRST_COMMENT = (
    "# Treat this as compromised: rotate or revoke the affected credential now."
)
SEMANTIC_COMMENT = (
    "# Remove the disclosed content and rotate any credentials it exposes."
)


class _Clock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now = self.now + timedelta(**kwargs)


@pytest.fixture
def clock(monkeypatch):
    c = _Clock(datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc))
    monkeypatch.setattr(memory_module, "utc_now", c)
    return c


@pytest.fixture
def memory():
    store = ProvenanceMemory(":memory:")
    yield store
    store.close()


class _StubSemantic:
    use_ollama = True

    def __init__(self, findings=None, status=None):
        self.calls: list[str] = []
        self.findings = list(findings or [])
        self.status = status or SemanticStatus(
            requested=True, used=True, fallback=False, model="stub-model"
        )

    def analyze(self, text: str) -> SemanticResult:
        self.calls.append(text)
        if not self.status.requested or not self.status.used:
            return SemanticResult(status=self.status, findings=[])
        return SemanticResult(status=self.status, findings=list(self.findings))


def _finding(**overrides) -> ForensicFinding:
    data = {
        "secret_type": "OPENAI_API_KEY",
        "masked_value": MASKED,
        "detector": "regex",
        "confidence": 0.99,
        "destination_file": ".env",
        "destination_line": 1,
        "destination_column": 1,
        "match_kind": MatchKind.EXACT,
    }
    data.update(overrides)
    return ForensicFinding(**data)


def test_remediation_strings_for_every_mode():
    finding = _finding(destination_file=".env")
    assert remediation_for(finding, "guard") == [FIRST_COMMENT]
    assert remediation_for(finding, "staged") == [
        FIRST_COMMENT,
        "git restore --staged -- .env",
        "# Remove the secret from .env, then:",
        "git add -- .env",
        "leaktrace scan --staged",
    ]
    assert remediation_for(finding, "unpushed") == [
        FIRST_COMMENT,
        "# Remove the secret from .env and rewrite the affected unpushed commits before pushing.",
        "leaktrace scan --unpushed",
    ]
    assert remediation_for(finding, "ci", range_spec="main..feature") == [
        FIRST_COMMENT,
        "# Remove the secret from .env and rewrite the affected branch commits before pushing.",
        "leaktrace scan --ci --range main..feature",
    ]
    assert remediation_for(finding, "log", log_arg="app.log") == [
        FIRST_COMMENT,
        "# Remove the secret from .env and rotate it.",
        "leaktrace scan --log app.log",
    ]


def test_remediation_quotes_paths_range_and_log_and_handles_semantic():
    finding = _finding(destination_file="my file.py")
    staged = remediation_for(finding, "staged")
    assert staged[1] == "git restore --staged -- 'my file.py'"
    assert staged[2] == "# Remove the secret from 'my file.py', then:"
    assert staged[3] == "git add -- 'my file.py'"
    ci = remediation_for(finding, "ci", range_spec="main..feature branch")
    assert ci[-1] == "leaktrace scan --ci --range 'main..feature branch'"
    log = remediation_for(finding, "log", log_arg="logs/app log.txt")
    assert log[-1] == "leaktrace scan --log 'logs/app log.txt'"

    semantic = _finding(match_kind=MatchKind.SEMANTIC, masked_value=SEMANTIC_MASKED_VALUE)
    assert remediation_for(semantic, "guard") == [SEMANTIC_COMMENT]
    assert remediation_for(semantic, "staged")[0] == SEMANTIC_COMMENT
    assert remediation_for(semantic, "staged")[-1] == "leaktrace scan --staged"
    with pytest.raises(ValueError):
        remediation_for(finding, "bogus")


def test_finding_ordering_key():
    findings = [
        _finding(destination_file="b.py", destination_line=2, secret_type="JWT"),
        _finding(destination_file="a.py", destination_line=10, secret_type="JWT"),
        _finding(destination_file="a.py", destination_line=2, commit="bbbb", secret_type="JWT"),
        _finding(destination_file="a.py", destination_line=2, commit="aaaa", secret_type="JWT"),
        _finding(destination_file="a.py", destination_line=2, commit="aaaa", secret_type="JWT", match_kind=MatchKind.PARTIAL, masked_value="x"),
    ]
    ordered = sort_findings(findings)
    assert [(f.destination_file, f.destination_line, f.commit, f.match_kind) for f in ordered] == [
        ("a.py", 2, "aaaa", MatchKind.EXACT),
        ("a.py", 2, "aaaa", MatchKind.PARTIAL),
        ("a.py", 2, "bbbb", MatchKind.EXACT),
        ("a.py", 10, None, MatchKind.EXACT),
        ("b.py", 2, None, MatchKind.EXACT),
    ]


def test_offset_to_position_and_build_findings_exact_unmatched(memory):
    memory.record(KEY, "OPENAI_API_KEY", "ENV_FILE", ".env:3")
    assert offset_to_position("ab\ncd\nef", 0) == (1, 1)
    assert offset_to_position("ab\ncd\nef", 3) == (2, 1)
    assert offset_to_position("ab\ncd\nef", 6, first_line=5) == (7, 1)

    text = f"first line\nkey = {KEY}\nother = {OTHER_KEY}"
    findings = build_findings(
        text,
        detector=Detector(),
        memory=memory,
        destination_file="app.py",
        first_line=10,
        mode="staged",
    )
    assert [finding.match_kind for finding in findings] == [
        MatchKind.EXACT,
        MatchKind.UNMATCHED,
    ]
    exact, unmatched = findings
    assert exact.secret_type == "OPENAI_API_KEY"
    assert exact.masked_value == MASKED
    assert exact.detector == "regex"
    assert exact.confidence == pytest.approx(0.99)
    assert exact.destination_file == "app.py"
    assert (exact.destination_line, exact.destination_column) == (11, 7)
    assert len(exact.origins) == 1
    assert exact.origins[0].source_type == "ENV_FILE"
    assert exact.origins[0].source_location == ".env:3"
    assert exact.commit is None
    assert exact.context is None
    assert exact.remediation[0] == FIRST_COMMENT
    assert "git restore --staged -- app.py" in exact.remediation
    assert exact.explanation is None

    assert unmatched.match_kind == MatchKind.UNMATCHED
    assert unmatched.secret_type == "OPENAI_API_KEY"
    assert unmatched.masked_value == OTHER_KEY[:4] + "****" + OTHER_KEY[-4:]
    assert unmatched.origins == []
    assert (unmatched.destination_line, unmatched.destination_column) == (12, 9)


def test_build_findings_partial_match(memory):
    memory.record(LONG_SECRET, "GENERIC_SECRET", "ENV_FILE", "config/.env:4")
    text = f"prefix {LONG_SECRET[2:16]} suffix"
    findings = build_findings(
        text,
        detector=Detector(),
        memory=memory,
        destination_file="log.txt",
        mode="log",
        log_arg="log.txt",
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.match_kind == MatchKind.PARTIAL
    assert finding.detector == "memory"
    assert finding.confidence == pytest.approx(0.70)
    assert finding.secret_type == "GENERIC_SECRET"
    assert finding.masked_value == LONG_MASKED
    assert (finding.destination_line, finding.destination_column) == (1, 8)
    assert [o.source_location for o in finding.origins] == ["config/.env:4"]
    assert finding.context is None
    assert "leaktrace scan --log log.txt" in finding.remediation


def test_build_findings_include_entropy_false_keeps_signatures_and_provenance(memory):
    text = f"/tmp/{LONG_SECRET}/notes.txt"
    assert build_findings(
        text,
        detector=Detector(),
        memory=None,
        destination_file="app.py",
    )
    assert (
        build_findings(
            text,
            detector=Detector(),
            memory=None,
            destination_file="app.py",
            include_entropy=False,
        )
        == []
    )

    memory.record(KEY, "OPENAI_API_KEY", "ENV_FILE", ".env:3")
    memory.record(LONG_SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:4")
    findings = build_findings(
        f"/tmp/{KEY}/{LONG_SECRET}/notes.txt",
        detector=Detector(),
        memory=memory,
        destination_file="app.py",
        include_entropy=False,
    )
    assert sorted((f.secret_type, f.match_kind) for f in findings) == [
        ("GENERIC_SECRET", MatchKind.PARTIAL),
        ("OPENAI_API_KEY", MatchKind.EXACT),
    ]
    assert all(f.remediation for f in findings)
    assert KEY not in str(findings)
    assert LONG_SECRET not in str(findings)


def test_build_findings_fixed_destination_and_context(memory):
    memory.record(KEY, "OPENAI_API_KEY", "ENV_FILE", ".env:3")
    findings = build_findings(
        "clean\n" + KEY,
        detector=Detector(),
        memory=memory,
        destination_file="app.py",
        fixed_destination=True,
        destination_line=42,
        destination_column=1,
        context="output:return",
        mode="guard",
    )
    assert len(findings) == 1
    finding = findings[0]
    assert (finding.destination_line, finding.destination_column) == (42, 1)
    assert finding.context == "output:return"
    assert finding.remediation == [FIRST_COMMENT]


def test_build_findings_candidate_url_context(memory):
    markdown = f"![x](https://cdn.example.test/pixel.png?token={KEY})"
    findings = build_findings(
        markdown, detector=Detector(), memory=None, destination_file="README.md"
    )
    assert findings
    assert findings[0].context == "markdown_image"

    plain_url = f"https://api.example.test/v1?token={KEY}"
    findings = build_findings(
        plain_url, detector=Detector(), memory=None, destination_file="app.log"
    )
    assert findings
    assert findings[0].context == "url_query"


def test_env_origin_path_and_workspace_normalization(tmp_path):
    assert env_origin_file_path("apps/api/.env:12") == "apps/api/.env"
    assert env_origin_file_path(".env:4") == ".env"
    assert env_origin_file_path("weird") == "weird"

    ws = tmp_path / "ws"
    assert normalize_workspace_path(".env", ws) == ".env"
    assert normalize_workspace_path("apps/../.env", ws) == ".env"
    assert normalize_workspace_path(str(ws / "config" / "prod.pem"), ws) == "config/prod.pem"
    outside = tmp_path / "outside" / "id_rsa"
    assert normalize_workspace_path(str(outside), ws) == outside.as_posix()
    assert normalize_workspace_path("config/prod.pem") == "config/prod.pem"


def test_file_access_attaches_to_env_and_claude_origins(tmp_path, memory):
    ws = tmp_path / "ws"
    memory.record(KEY, "OPENAI_API_KEY", "ENV_FILE", ".env:3")
    memory.record(
        KEY,
        "OPENAI_API_KEY",
        "CLAUDE_CODE",
        "claude_session_s1:turn_2",
        session_id="s1",
    )
    memory.record_file_access(
        ".env", "Read", "read", session_id="s1",
        source_location="claude_session_s1:turn_2",
    )
    memory.record_file_access(
        ".env", "Read", "read", session_id="other",
        source_location="claude_session_other:turn_1",
    )
    memory.record_file_access(
        "config/prod.pem", "Write", "write", session_id="s1",
        source_location="claude_session_s1:turn_2",
    )
    findings = build_findings(
        f"use {KEY}",
        detector=Detector(),
        memory=memory,
        destination_file="app.py",
        workspace_root=ws,
    )
    origins = findings[0].origins
    assert [origin.source_type for origin in origins] == ["ENV_FILE", "CLAUDE_CODE"]

    env_origin, claude_origin = origins
    assert [(e.file_path, e.tool_name, e.event_kind) for e in env_origin.file_access] == [
        (".env", "Read", "read"),
        (".env", "Read", "read"),
    ]
    assert {e.session_id for e in env_origin.file_access} == {"s1", "other"}

    assert [
        (e.file_path, e.tool_name, e.event_kind) for e in claude_origin.file_access
    ] == [(".env", "Read", "read"), ("config/prod.pem", "Write", "write")]
    assert {e.session_id for e in claude_origin.file_access} == {"s1"}
    assert all(
        e.source_location == "claude_session_s1:turn_2"
        for e in claude_origin.file_access
    )


def test_file_access_does_not_attach_on_session_or_path_mismatch(tmp_path, memory):
    ws = tmp_path / "ws"
    memory.record(
        KEY, "OPENAI_API_KEY", "CLAUDE_CODE", "claude_session_s2:turn_9", session_id="s2"
    )
    memory.record_file_access(
        ".env", "Read", "read", session_id="s1",
        source_location="claude_session_s1:turn_2",
    )
    findings = build_findings(
        f"use {KEY}",
        detector=Detector(),
        memory=memory,
        destination_file="app.py",
        workspace_root=ws,
    )
    assert findings[0].origins[0].file_access == []

    other_memory = ProvenanceMemory(":memory:")
    try:
        other_memory.record(KEY, "OPENAI_API_KEY", "ENV_FILE", ".env:3")
        other_memory.record_file_access(
            "config/prod.pem", "Read", "read", session_id="s1",
            source_location="claude_session_s1:turn_2",
        )
        findings = build_findings(
            f"use {KEY}",
            detector=Detector(),
            memory=other_memory,
            destination_file="app.py",
            workspace_root=ws,
        )
        assert findings[0].origins[0].file_access == []
    finally:
        other_memory.close()


def test_file_access_expiry_hides_evidence(tmp_path, memory, clock):
    ws = tmp_path / "ws"
    memory.record(KEY, "OPENAI_API_KEY", "ENV_FILE", ".env:3", ttl_days=30)
    memory.record_file_access(
        ".env", "Read", "read", session_id="s1",
        source_location="claude_session_s1:turn_1", ttl_days=0.5,
    )
    clock.advance(days=1)
    findings = build_findings(
        f"use {KEY}",
        detector=Detector(),
        memory=memory,
        destination_file="app.py",
        workspace_root=ws,
    )
    assert len(findings[0].origins) == 1
    assert findings[0].origins[0].file_access == []


def test_attach_file_access_deduplicates_and_sorts_oldest_first():
    older = OriginTrace(
        source_type="ENV_FILE",
        source_location=".env:1",
        masked_preview=MASKED,
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        last_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        expires_at=datetime(2026, 2, 1, tzinfo=timezone.utc),
    )
    newer = older.model_copy(
        update={"first_seen": datetime(2026, 1, 2, tzinfo=timezone.utc)}
    )
    duplicate = older.model_copy(
        update={"first_seen": datetime(2026, 1, 3, tzinfo=timezone.utc)}
    )
    result = attach_file_access([newer, older, duplicate], None)
    assert len(result) == 1
    assert result[0].first_seen == older.first_seen


def test_semantic_to_finding_and_remediation():
    semantic = SemanticFinding(
        secret_type="PROMPT_INJECTION",
        confidence=0.8,
        explanation="bad instructions",
    )
    finding = semantic_to_finding(
        semantic,
        destination_file="app.py",
        destination_line=7,
        mode="ci",
        range_spec="main..head",
    )
    assert finding.secret_type == "PROMPT_INJECTION"
    assert finding.masked_value == SEMANTIC_MASKED_VALUE
    assert finding.detector == "ollama"
    assert finding.confidence == pytest.approx(0.8)
    assert finding.match_kind == MatchKind.SEMANTIC
    assert finding.origins == []
    assert finding.explanation == "bad instructions"
    assert (finding.destination_line, finding.destination_column) == (7, 1)
    assert finding.remediation[0] == SEMANTIC_COMMENT
    assert finding.remediation[-1] == "leaktrace scan --ci --range main..head"


def test_semantic_findings_for_text_blocks_categories_and_strict():
    finding = SemanticFinding(
        secret_type="LEAKED_SYSTEM_PROMPT", confidence=0.75, explanation="reason"
    )
    stub = _StubSemantic(findings=[finding])
    text = "a" * 7000 + "\n" + "b" * 7000
    findings, status = semantic_findings_for_text(
        text,
        stub,
        destination_file="app.log",
        first_line=20,
        mode="log",
        log_arg="app.log",
    )
    assert len(stub.calls) == 2
    assert len(stub.calls[0]) == 7001
    assert len(stub.calls[1]) == 7000
    assert [f.destination_line for f in findings] == [20, 21]
    assert all(f.destination_column == 1 for f in findings)
    assert all(f.match_kind == MatchKind.SEMANTIC for f in findings)
    assert all(f.context is None for f in findings)
    assert all(f.masked_value == SEMANTIC_MASKED_VALUE for f in findings)
    assert all(f.origins == [] for f in findings)
    assert status.used is True
    assert findings[0].remediation[0] == SEMANTIC_COMMENT
    assert findings[0].remediation[-1] == "leaktrace scan --log app.log"

    filtered_stub = _StubSemantic(
        findings=[
            SemanticFinding(secret_type="PROMPT_INJECTION", confidence=0.9, explanation="x"),
            finding,
        ]
    )
    selected, _ = semantic_findings_for_text(
        "input",
        filtered_stub,
        destination_file="app.py",
        fixed_destination=True,
        destination_line=77,
        destination_column=3,
        context="input:prompt",
        categories={"PROMPT_INJECTION"},
    )
    assert [f.secret_type for f in selected] == ["PROMPT_INJECTION"]
    assert (selected[0].destination_line, selected[0].destination_column) == (77, 3)
    assert selected[0].context == "input:prompt"

    fallback_status = SemanticStatus(
        requested=True, used=False, fallback=True, model="stub-model", error="offline"
    )
    fallback_stub = _StubSemantic(status=fallback_status)
    with pytest.raises(SemanticUnavailableError):
        semantic_findings_for_text(
            "text", fallback_stub, destination_file="a.py", strict=True
        )
    empty, status = semantic_findings_for_text(
        "text", fallback_stub, destination_file="a.py"
    )
    assert empty == []
    assert status.fallback is True

    never_called = _StubSemantic(findings=[finding])
    assert never_called.calls == []
    disabled = SemanticGuard(use_ollama=False)
    no_findings, disabled_status = semantic_findings_for_text(
        "text", disabled, destination_file="a.py"
    )
    assert no_findings == []
    assert disabled_status.requested is False
    none_findings, none_status = semantic_findings_for_text(
        "text", None, destination_file="a.py"
    )
    assert none_findings == []
    assert none_status.requested is False


def test_semantic_findings_for_text_blank_text_probes_availability():
    from leaktrace.semantic import SEMANTIC_PROBE_TEXT

    fallback_status = SemanticStatus(
        requested=True, used=False, fallback=True, model="stub-model", error="offline"
    )
    fallback_stub = _StubSemantic(status=fallback_status)
    with pytest.raises(SemanticUnavailableError):
        semantic_findings_for_text(
            "   \n\t", fallback_stub, destination_file="a.py", strict=True
        )
    assert fallback_stub.calls == [SEMANTIC_PROBE_TEXT]

    healthy = _StubSemantic(findings=[])
    findings, status = semantic_findings_for_text(
        "   \n", healthy, destination_file="a.py"
    )
    assert findings == []
    assert status.used is True
    assert healthy.calls == [SEMANTIC_PROBE_TEXT]


def test_monitor_finding_hash_is_stable_domain_separated_and_safe():
    finding = ForensicFinding(
        secret_type="OPENAI_API_KEY",
        masked_value=MASKED,
        detector="regex",
        confidence=0.99,
        destination_file="tool:claude-code:Bash",
        destination_line=1,
        destination_column=1,
        match_kind=MatchKind.UNMATCHED,
        origins=[],
        remediation=[],
        context='tool:arguments["command"]',
    )
    digest = monitor_finding_hash(finding)
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    payload = json.dumps(
        ["OPENAI_API_KEY", MASKED, "regex", "unmatched"],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    expected = hashlib.sha256(("lt-monitor-v1:" + payload).encode("utf-8")).hexdigest()
    assert digest == expected
    assert digest == monitor_finding_hash(finding.model_copy(deep=True))
    assert KEY not in digest and MASKED not in digest
    variants = [
        finding.model_copy(update={"secret_type": "GITHUB_TOKEN"}),
        finding.model_copy(
            update={"masked_value": OTHER_KEY[:4] + "****" + OTHER_KEY[-4:]}
        ),
        finding.model_copy(update={"detector": "memory"}),
        finding.model_copy(update={"match_kind": MatchKind.PARTIAL}),
    ]
    assert all(monitor_finding_hash(item) != digest for item in variants)
    other_tool = finding.model_copy(
        update={"destination_file": "tool:mcp:WebFetch", "context": "tool:arguments[url]"}
    )
    assert monitor_finding_hash(other_tool) == digest
