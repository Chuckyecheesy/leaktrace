"""Pydantic models and safe preview helpers.

Public findings never carry raw secret values. ``SecretCandidate`` keeps the raw
value in a ``SecretStr`` that is excluded from serialization, dumps and reprs.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class SecretType(str, Enum):
    OPENAI_API_KEY = "OPENAI_API_KEY"
    ANTHROPIC_API_KEY = "ANTHROPIC_API_KEY"
    AWS_ACCESS_KEY_ID = "AWS_ACCESS_KEY_ID"
    AWS_SECRET_ACCESS_KEY = "AWS_SECRET_ACCESS_KEY"
    GITHUB_TOKEN = "GITHUB_TOKEN"
    STRIPE_API_KEY = "STRIPE_API_KEY"
    SLACK_TOKEN = "SLACK_TOKEN"
    SLACK_WEBHOOK_URL = "SLACK_WEBHOOK_URL"
    PRIVATE_KEY = "PRIVATE_KEY"
    JWT = "JWT"
    GENERIC_SECRET = "GENERIC_SECRET"
    HIGH_ENTROPY_SECRET = "HIGH_ENTROPY_SECRET"


class SourceType(str, Enum):
    ENV_FILE = "ENV_FILE"
    CLAUDE_CODE = "CLAUDE_CODE"
    RUNTIME_INPUT = "RUNTIME_INPUT"
    RAG_DOC = "RAG_DOC"
    TOOL_CALL = "TOOL_CALL"


SECRET_TYPE_LABELS: dict[str, str] = {
    SecretType.OPENAI_API_KEY.value: "OpenAI API key",
    SecretType.ANTHROPIC_API_KEY.value: "Anthropic API key",
    SecretType.AWS_ACCESS_KEY_ID.value: "AWS access key ID",
    SecretType.AWS_SECRET_ACCESS_KEY.value: "AWS secret access key",
    SecretType.GITHUB_TOKEN.value: "GitHub token",
    SecretType.STRIPE_API_KEY.value: "Stripe API key",
    SecretType.SLACK_TOKEN.value: "Slack token",
    SecretType.SLACK_WEBHOOK_URL.value: "Slack webhook URL",
    SecretType.PRIVATE_KEY.value: "Private key",
    SecretType.JWT.value: "JSON Web Token",
    SecretType.GENERIC_SECRET.value: "Generic secret",
    SecretType.HIGH_ENTROPY_SECRET.value: "High-entropy secret",
    "LEAKED_SYSTEM_PROMPT": "Semantic: leaked system prompt",
    "CONFIDENTIAL_BUSINESS_LOGIC": "Semantic: confidential business logic",
    "PROMPT_INJECTION": "Semantic: indirect prompt injection",
    "SHELL_EXFILTRATION": "Shell side-effect exfiltration",
    "SENSITIVE_FILE_READ": "Sensitive file read",
}

SOURCE_TYPE_LABELS: dict[str, str] = {
    SourceType.ENV_FILE.value: "dotenv file",
    SourceType.CLAUDE_CODE.value: "Claude Code session",
    SourceType.RUNTIME_INPUT.value: "runtime input",
    SourceType.RAG_DOC.value: "RAG document",
    SourceType.TOOL_CALL.value: "tool call",
}


def label_for_secret_type(secret_type: str) -> str:
    return SECRET_TYPE_LABELS.get(secret_type, secret_type.replace("_", " ").title())


def mask_secret(value: str) -> str:
    """Return a safe preview: first 4 + ``****`` + last 4 characters.

    Values of 8 characters or fewer are fully masked so the preview can never
    reconstruct or reveal the whole value.
    """
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


class SecretCandidate(BaseModel):
    """A detection in memory. Raw value is excluded from output/serialization."""

    model_config = ConfigDict(extra="forbid")

    secret_type: str
    raw_value: SecretStr = Field(exclude=True, repr=False)
    start: int
    end: int
    confidence: float = Field(ge=0.0, le=1.0)
    detector: str
    signature: str | None = None
    encoding: str | None = None
    context: str | None = None

    @property
    def raw(self) -> str:
        return self.raw_value.get_secret_value()

    @property
    def masked_preview(self) -> str:
        return mask_secret(self.raw)


class FileAccessEvidence(BaseModel):
    """One sensitive file read or write observed in a Claude Code tool call.

    The model stores paths and provenance metadata only, never file contents.
    """

    model_config = ConfigDict(extra="forbid")

    file_path: str
    tool_name: str
    event_kind: Literal["read", "write"]
    session_id: str | None = None
    source_location: str
    occurred_at: datetime


class FileAccessRecord(BaseModel):
    """A stored file-access event with row identity and TTL bookkeeping."""

    id: int
    file_path: str
    tool_name: str
    event_kind: Literal["read", "write"]
    session_id: str | None = None
    source_location: str
    occurred_at: datetime
    last_seen_at: datetime
    expires_at: datetime

    def to_evidence(self) -> FileAccessEvidence:
        return FileAccessEvidence(
            file_path=self.file_path,
            tool_name=self.tool_name,
            event_kind=self.event_kind,
            session_id=self.session_id,
            source_location=self.source_location,
            occurred_at=self.occurred_at,
        )


class OriginTrace(BaseModel):
    source_type: str
    source_location: str
    session_id: str | None = None
    masked_preview: str
    first_seen: datetime
    last_seen: datetime
    expires_at: datetime
    file_access: list[FileAccessEvidence] = Field(default_factory=list)


class MatchKind(str, Enum):
    EXACT = "exact"
    PARTIAL = "partial"
    UNMATCHED = "unmatched"
    SEMANTIC = "semantic"


class ForensicFinding(BaseModel):
    """A safe, display-ready finding. It never contains raw secrets."""

    secret_type: str
    masked_value: str
    detector: str
    confidence: float = Field(ge=0.0, le=1.0)
    destination_file: str
    destination_line: int = Field(ge=1)
    destination_column: int = Field(ge=1)
    match_kind: MatchKind
    origins: list[OriginTrace] = Field(default_factory=list)
    remediation: list[str] = Field(default_factory=list)
    explanation: str | None = None
    commit: str | None = None
    context: str | None = None


class ProvenanceEntry(BaseModel):
    """One origin record from SQLite. Contains hashes and a masked preview only."""

    id: int
    secret_sha256: str
    ngram_hashes: list[str]
    masked_preview: str
    secret_type: str
    source_type: str
    source_location: str
    session_id: str | None = None
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime


class IndexStats(BaseModel):
    files_scanned: int = 0
    units_scanned: int = 0
    secrets_indexed: int = 0
    access_events_indexed: int = 0
    errors: list[str] = Field(default_factory=list)


class MonitorCount(BaseModel):
    """One local monitor-mode count row: safe tool, category, hash, and count."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    category: str
    finding_hash: str
    count: int = Field(gt=0)


class SemanticStatus(BaseModel):
    requested: bool = False
    used: bool = False
    fallback: bool = False
    model: str | None = None
    error: str | None = None


class SemanticFinding(BaseModel):
    secret_type: str
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str


class SemanticResult(BaseModel):
    status: SemanticStatus
    findings: list[SemanticFinding] = Field(default_factory=list)


class ScanReport(BaseModel):
    mode: str
    findings: list[ForensicFinding] = Field(default_factory=list)
    blocks_scanned: int = 0
    commits_scanned: int = 0
    files_scanned: int = 0
    semantic: SemanticStatus | None = None
    warnings: list[str] = Field(default_factory=list)


ScanMode = Literal["staged", "unpushed", "ci", "log"]
