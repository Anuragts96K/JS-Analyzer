"""Data models for JS Analyzer."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


@dataclass
class Finding:
    ftype: str
    name: str
    value: str
    source: str
    line: int
    context: str
    confidence: float
    category: str = "crypto"
    encoding: str = ""
    byte_length: int | None = None
    notes: str = ""
    occurrences: int = 1
    lines: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # Keep the serialized shape stable and readable.
        data["confidence"] = round(float(self.confidence), 2)
        return data


@dataclass
class SourceDocument:
    source: str
    text: str
    kind: str = "text"
    url: str = ""


@dataclass
class ScanReport:
    project: str
    generated_at: str
    findings: list[Finding] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "generated_at": self.generated_at,
            "sources": self.sources,
            "errors": self.errors,
            "stats": self.stats,
            "findings": [f.to_dict() for f in self.findings],
        }
