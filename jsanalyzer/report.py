"""JSON and Markdown report generation."""
from __future__ import annotations

import json
from pathlib import Path

from .models import ScanReport

TYPE_LABELS = {
    "algorithm": "Algorithm",
    "mode": "Mode",
    "library": "Library",
    "envelope": "Envelope field",
    "key_material": "Key material",
    "iv": "IV / nonce",
    "salt": "Salt",
    "hmac_key": "HMAC key",
    "private_key": "Private key",
    "token_seed": "Token seed",
    "endpoint": "Endpoint",
    "jwt": "JWT",
}


def _fmt_value(value: str, limit: int = 140) -> str:
    one_line = " ".join(str(value).split())
    if len(one_line) > limit:
        return one_line[:limit] + "…"
    return one_line


def _md_escape(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: ScanReport) -> str:
    stats = report.stats or {}
    lines: list[str] = []
    lines.append(f"# JS Analyzer — Crypto Recon Report")
    lines.append("")
    lines.append(f"**Project:** {report.project}  ")
    lines.append(f"**Generated:** {report.generated_at}  ")
    lines.append(f"**Sources scanned:** {stats.get('sources', len(report.sources))}  ")
    lines.append(f"**Findings:** {stats.get('findings', len(report.findings))}  ")
    lines.append(f"**High confidence:** {stats.get('high_confidence', 0)}  ")
    lines.append("")
    lines.append("> Static analysis only. The scanner never executes JavaScript. Use only on applications you are authorized to test.")
    lines.append("")

    if stats:
        lines.append("## Summary")
        lines.append("")
        if stats.get("algorithms"):
            lines.append("- **Algorithms:** " + ", ".join(stats["algorithms"]))
        if stats.get("modes"):
            lines.append("- **Modes:** " + ", ".join(stats["modes"]))
        if stats.get("libraries"):
            lines.append("- **Libraries:** " + ", ".join(stats["libraries"]))
        if stats.get("envelopes"):
            lines.append("- **Envelope fields:** " + ", ".join(stats["envelopes"]))
        lines.append(f"- **Key material findings:** {stats.get('key_material', 0)}")
        lines.append(f"- **Endpoint findings:** {stats.get('endpoints', 0)}")
        lines.append("")

    groups: dict[str, list] = {}
    for finding in report.findings:
        groups.setdefault(finding.ftype, []).append(finding)

    if groups:
        lines.append("## Findings")
        lines.append("")
        for ftype in sorted(groups, key=lambda t: (-len(groups[t]), t)):
            items = groups[ftype]
            lines.append(f"### {TYPE_LABELS.get(ftype, ftype)} ({len(items)})")
            lines.append("")
            lines.append("| Confidence | Name | Value | Encoding | Bytes | Source | Line | Notes |")
            lines.append("|---:|---|---|---|---:|---|---:|---|")
            for f in items:
                lines.append(
                    "| {conf} | `{name}` | `{value}` | {enc} | {bytes} | `{source}` | {line} | {notes} |".format(
                        conf=f"{f.confidence:.2f}",
                        name=_md_escape(f.name),
                        value=_md_escape(_fmt_value(f.value)),
                        enc=_md_escape(f.encoding) or "",
                        bytes=f.byte_length if f.byte_length is not None else "",
                        source=_md_escape(f.source),
                        line=f.line,
                        notes=_md_escape(f.notes),
                    )
                )
            lines.append("")

    if report.errors:
        lines.append("## Errors / skipped sources")
        lines.append("")
        for error in report.errors:
            lines.append(f"- {error}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_json(report: ScanReport, path: str | Path) -> None:
    Path(path).write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")


def write_markdown(report: ScanReport, path: str | Path) -> None:
    Path(path).write_text(to_markdown(report), encoding="utf-8")
