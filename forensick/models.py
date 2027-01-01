from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional


@dataclass
class Config:
    mode: str = "standard"
    budget: float = 120
    max_depth: int = 5
    max_files: int = 1000
    max_file_bytes: int = 64 * 1024 * 1024
    max_child_bytes: int = 16 * 1024 * 1024
    max_extracted_bytes: int = 256 * 1024 * 1024
    max_findings: int = 10000
    max_decode_candidates: int = 300
    flag_prefixes: list[str] = field(default_factory=list)
    archive_password: Optional[str] = field(default=None, repr=False)
    tools: list[str] = field(default_factory=list)
    tool_timeout: float = 20
    focus: list[str] = field(default_factory=list)
    redact: bool = False
    quiet: bool = False
    disable: list[str] = field(default_factory=list)
    disk_offset: int = 0
    prefix_only: bool = False
    jwt_key_file: Optional[str] = None
    jwt_algorithm: Optional[str] = None
    jwt_audience: Optional[str] = None
    jwt_issuer: Optional[str] = None
    jwt_check_claims: bool = False
    key_password_file: Optional[str] = None
    audio_seconds: float = 120
    recover_deleted: bool = False
    max_recover: int = 100
    symbol_dirs: list[str] = field(default_factory=list)
    max_sqlite_rows: int = 10000
    # Unpack files of any size to disk, within max_extracted_bytes. Off means max_child_bytes is a hard limit.
    large_files: bool = False
    # Limits that grow with the input: "budget", "extracted".
    auto_limits: list[str] = field(default_factory=list)


@dataclass
class Artifact:
    id: str
    path: str
    label: str
    parent: Optional[str]
    method: str
    depth: int
    size: int = 0
    inspected_bytes: int = 0
    sha256: str = ""
    hash_scope: str = ""
    kind: str = "unknown"
    duplicate_of: Optional[str] = None
    status: str = "queued"
    metadata: dict = field(default_factory=dict)


@dataclass
class Finding:
    id: str
    artifact: str
    category: str
    title: str
    value: str
    confidence: str
    method: str
    offset: Optional[int] = None
    details: dict = field(default_factory=dict)

    def to_dict(self, redact=False):
        result = asdict(self)
        if redact and self.category in {"credential", "key", "token", "flag"}:
            result["value"] = "[REDACTED]"
            result["details"] = {"redacted": True}
        return result
