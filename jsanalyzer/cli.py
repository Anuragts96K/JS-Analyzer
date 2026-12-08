"""Command-line interface for JS Analyzer."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .fetcher import collect_from_url, parse_har, parse_source_map
from .models import SourceDocument
from .report import to_markdown, write_json, write_markdown
from .scanner import scan_documents

SCAN_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".har", ".json", ".map", ".txt"}


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _file_documents(path: Path) -> tuple[list[SourceDocument], list[str]]:
    docs: list[SourceDocument] = []
    errors: list[str] = []
    if not path.exists():
        return docs, [f"{path}: not found"]
    if path.is_dir():
        for child in sorted(path.rglob("*")):
            if not child.is_file() or child.suffix.lower() not in SCAN_EXTENSIONS:
                continue
            child_docs, child_errors = _file_documents(child)
            docs.extend(child_docs)
            errors.extend(child_errors)
        return docs, errors

    text = _read_text(path)
    suffix = path.suffix.lower()
    label = str(path)
    if suffix == ".har":
        har_docs, har_errors = parse_har(text)
        docs.extend(har_docs)
        errors.extend(f"{label}: {e}" for e in har_errors)
    elif suffix == ".map":
        docs.extend(parse_source_map(text, label))
    else:
        docs.append(SourceDocument(source=label, text=text, kind="file"))
    return docs, errors


def _print_summary(report) -> None:
    stats = report.stats or {}
    print(f"Project: {report.project}")
    print(f"Sources: {stats.get('sources', 0)}  Findings: {stats.get('findings', 0)}  High confidence: {stats.get('high_confidence', 0)}")
    if stats.get("algorithms"):
        print("Algorithms:", ", ".join(stats["algorithms"]))
    if stats.get("modes"):
        print("Modes:", ", ".join(stats["modes"]))
    if stats.get("libraries"):
        print("Libraries:", ", ".join(stats["libraries"]))
    if report.findings:
        print("\nTop findings:")
        for finding in report.findings[:12]:
            value = " ".join(finding.value.split())
            if len(value) > 80:
                value = value[:77] + "…"
            print(f"  [{finding.confidence:.2f}] {finding.ftype:13} {finding.name:24} {value}")
    if report.errors:
        print("\nErrors / skipped:")
        for error in report.errors[:12]:
            print("  -", error)
        if len(report.errors) > 12:
            print(f"  … and {len(report.errors) - 12} more")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jsanalyzer",
        description="Static crypto recon for JavaScript bundles. Does not execute JavaScript.",
    )
    parser.add_argument("--url", action="append", default=[], help="URL to fetch (page or JS). Repeatable.")
    parser.add_argument("--file", action="append", default=[], help="Local file to scan. Repeatable.")
    parser.add_argument("--dir", action="append", default=[], help="Directory to scan recursively. Repeatable.")
    parser.add_argument("--project", default="scan", help="Project label used in the report.")
    parser.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout in seconds (default: 20).")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification for URL fetches.")
    parser.add_argument("--no-inline", action="store_true", help="Skip inline <script> bodies when scanning HTML.")
    parser.add_argument("--no-source-maps", action="store_true", help="Do not fetch source maps.")
    parser.add_argument("--no-external", action="store_true", help="Only fetch scripts from the page's origin.")
    parser.add_argument("--max-scripts", type=int, default=40, help="Maximum scripts fetched per HTML page.")
    parser.add_argument("--out", default="js_analyzer_report.json", help="JSON report path.")
    parser.add_argument("--md", default="js_analyzer_report.md", help="Markdown report path.")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 2 if any finding has confidence >= 0.75.")
    args = parser.parse_args(argv)

    docs: list[SourceDocument] = []
    errors: list[str] = []
    options = {
        "timeout": args.timeout,
        "insecure": args.insecure,
        "include_inline": not args.no_inline,
        "include_source_maps": not args.no_source_maps,
        "include_external": not args.no_external,
        "max_scripts": args.max_scripts,
    }

    for file_name in args.file:
        file_docs, file_errors = _file_documents(Path(file_name))
        docs.extend(file_docs)
        errors.extend(file_errors)

    for dir_name in args.dir:
        dir_docs, dir_errors = _file_documents(Path(dir_name))
        docs.extend(dir_docs)
        errors.extend(dir_errors)

    for url in args.url:
        url_docs, url_errors = collect_from_url(url, options)
        docs.extend(url_docs)
        errors.extend(url_errors)

    if not docs and not errors:
        parser.error("provide at least one --url, --file, or --dir")

    report = scan_documents(docs, project=args.project, errors=errors)
    write_json(report, args.out)
    write_markdown(report, args.md)

    _print_summary(report)
    print(f"\nJSON: {args.out}")
    print(f"Markdown: {args.md}")

    if args.fail_on_high and any(f.confidence >= 0.75 for f in report.findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
