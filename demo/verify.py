#!/usr/bin/env python3
"""Score JS Analyzer against the deliberately vulnerable demo app.

The demo under ``demo/vuln-app`` contains a known set of planted secrets and a
known set of decoys. This script runs the real scanner (no mocks) and checks:

  * recall     - every planted secret is found with the expected type
  * precision  - no non-secret value is reported as key material
  * coverage   - algorithms, modes, libraries, envelope fields and endpoints

Usage (from the project root):

    python demo/verify.py
    python demo/verify.py --serve
    python demo/verify.py --url http://127.0.0.1:8899/
    python demo/verify.py --report /tmp/demo-report.json

Exit code 0 means the scanner passed every check, 1 means it did not.
"""
from __future__ import annotations

import argparse
import functools
import http.server
import json
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from jsanalyzer import fetcher  # noqa: E402
from jsanalyzer.models import ScanReport, SourceDocument  # noqa: E402
from jsanalyzer.scanner import KEY_TYPES, scan_documents  # noqa: E402

DEMO_DIR = HERE / "vuln-app"
GROUND_TRUTH = HERE / "ground-truth.json"


def normalize(value: str) -> str:
    return "".join(value.split()).lower()


def local_documents() -> list[SourceDocument]:
    docs: list[SourceDocument] = []
    for path in sorted(DEMO_DIR.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".js", ".html", ".htm"}:
            continue
        label = path.relative_to(DEMO_DIR).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() in {".html", ".htm"}:
            _scripts, inline = fetcher.extract_html(text, f"file:///{label}")
            docs.append(
                SourceDocument(source=label, text=fetcher.blank_inline_scripts(text), kind="html")
            )
            for index, doc in enumerate(inline, start=1):
                doc.source = f"{label}#inline-{index}"
            docs.extend(inline)
        else:
            docs.append(SourceDocument(source=label, text=text, kind="script"))
    return docs


def url_documents(url: str) -> tuple[list[SourceDocument], list[str]]:
    return fetcher.collect_from_url(
        url,
        {"include_inline": True, "include_source_maps": True, "timeout": 10},
    )


def serve_demo() -> tuple[http.server.ThreadingHTTPServer, str, threading.Thread]:
    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_args) -> None:  # noqa: D401 - silence demo server
            return

    handler = functools.partial(QuietHandler, directory=str(DEMO_DIR))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    return httpd, url, thread


def same_value(a: str, b: str) -> bool:
    return normalize(a) == normalize(b)


def run_checks(report: ScanReport, truth: dict, mode: str, errors: list[str]) -> int:
    findings = report.findings
    key_findings = [f for f in findings if f.ftype in KEY_TYPES]
    secrets = truth["secrets"]
    decoys = truth["decoys"]

    secret_values = {normalize(s["value"]) for s in secrets}
    matched_findings = [f for f in key_findings if normalize(f.value) in secret_values]
    noise = [f for f in key_findings if normalize(f.value) not in secret_values]

    print("== JS Analyzer ground-truth verification ==")
    print(f"Mode: {mode}")
    print(f"Sources scanned: {len(report.sources)} ({', '.join(report.sources)})")
    print(f"Total findings: {len(findings)}   key-material findings: {len(key_findings)}")
    if errors:
        print("Fetch/scanner errors:")
        for error in errors:
            print(f"  - {error}")
    print()

    failures = 0

    # ---- recall + type checks -------------------------------------------
    print("Planted secrets")
    matched_secrets = 0
    for secret in secrets:
        finding = next(
            (f for f in key_findings if same_value(f.value, secret["value"])),
            None,
        )
        if finding is None:
            failures += 1
            print(f"  [MISS ] {secret['id']:<22} not found")
            continue
        if finding.ftype != secret["ftype"]:
            failures += 1
            print(
                f"  [TYPE ] {secret['id']:<22} found as {finding.ftype}, "
                f"expected {secret['ftype']}"
            )
            continue
        matched_secrets += 1
        print(
            f"  [ ok  ] {secret['id']:<22} {finding.ftype:<12} "
            f"conf {finding.confidence:.2f}  {finding.source}:{finding.line}"
        )

    # ---- precision -------------------------------------------------------
    print()
    print("Noise in key-material results")
    if noise:
        failures += 1
        for finding in noise:
            print(
                f"  [noise] {finding.name:<24} {finding.value[:60]!r} "
                f"({finding.source}:{finding.line}, conf {finding.confidence:.2f})"
            )
    else:
        print("  [ ok  ] none")

    flagged_decoys = [
        f
        for f in findings
        if f.ftype in KEY_TYPES | {"endpoint"}
        and any(same_value(f.value, decoy) for decoy in decoys)
    ]
    print()
    print("Decoys (must not be reported)")
    if flagged_decoys:
        failures += 1
        for finding in flagged_decoys:
            print(f"  [FLAG ] {finding.ftype:<10} {finding.value[:70]!r} ({finding.source})")
    else:
        print(f"  [ ok  ] none of {len(decoys)} decoys flagged")

    # ---- feature coverage ------------------------------------------------
    print()
    print("Feature coverage")
    stats = report.stats
    checks = [
        ("algorithms", truth["expected_algorithms"], stats.get("algorithms", [])),
        ("modes", truth["expected_modes"], stats.get("modes", [])),
        ("libraries", truth["expected_libraries"], stats.get("libraries", [])),
        ("envelopes", truth["expected_envelopes"], stats.get("envelopes", [])),
        (
            "key types",
            truth["expected_key_types"],
            sorted({f.ftype for f in key_findings}),
        ),
    ]
    for label, expected, actual in checks:
        missing = [item for item in expected if item not in actual]
        if missing:
            failures += 1
            print(f"  [MISS ] {label}: missing {', '.join(missing)} (saw {', '.join(actual) or 'none'})")
        else:
            print(f"  [ ok  ] {label}: {', '.join(expected)}")

    endpoint_values = {f.value for f in findings if f.ftype == "endpoint"}
    missing_endpoints = [
        item for item in truth["expected_endpoints"]
        if not any(same_value(item, value) for value in endpoint_values)
    ]
    if missing_endpoints:
        failures += 1
        print(f"  [MISS ] endpoints: missing {', '.join(missing_endpoints)}")
    else:
        print(f"  [ ok  ] endpoints: {', '.join(truth['expected_endpoints'])}")

    if not any(f.ftype == "jwt" for f in findings):
        failures += 1
        print("  [MISS ] jwt: no JWT-shaped token found")
    else:
        print("  [ ok  ] jwt: JWT-shaped token found")

    # ---- score -----------------------------------------------------------
    recall = matched_secrets / len(secrets) if secrets else 0.0
    precision = (
        len(matched_findings) / len(key_findings) if key_findings else 0.0
    )
    print()
    print(
        f"Recall: {matched_secrets}/{len(secrets)} ({recall:.1%})   "
        f"Precision: {len(matched_findings)}/{len(key_findings)} ({precision:.1%})"
    )
    passed = failures == 0
    print()
    print("RESULT:", "PASS" if passed else f"FAIL ({failures} check(s) failed)")
    return 0 if passed else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Scan a running copy of the demo instead of local files.")
    parser.add_argument("--serve", action="store_true", help="Serve the demo locally and scan it over HTTP.")
    parser.add_argument("--report", help="Write the full analyzer report JSON to this path.")
    args = parser.parse_args(argv)

    truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    httpd = None
    try:
        if args.serve:
            httpd, url, _thread = serve_demo()
            docs, errors = url_documents(url)
            mode = f"HTTP via built-in server ({url})"
        elif args.url:
            docs, errors = url_documents(args.url)
            mode = f"HTTP ({args.url})"
        else:
            docs = local_documents()
            errors = []
            mode = "local files"
        report = scan_documents(docs, project="vulnerable-demo", errors=errors)
        if args.report:
            Path(args.report).write_text(
                json.dumps(report.to_dict(), indent=2), encoding="utf-8"
            )
        return run_checks(report, truth, mode, report.errors)
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
