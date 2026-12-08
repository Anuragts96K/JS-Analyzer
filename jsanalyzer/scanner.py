"""Static JavaScript crypto scanner.

The scanner never executes JavaScript. It only reads text and applies regexes
and conservative heuristics to surface crypto-related material for review.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Iterable

from . import rules
from .models import Finding, ScanReport, SourceDocument

KEY_TYPES = {"key_material", "iv", "salt", "hmac_key", "private_key", "token_seed"}


def _finding(
    *,
    ftype: str,
    name: str,
    value: str,
    source: str,
    text: str,
    start: int,
    end: int,
    confidence: float,
    notes: str = "",
    encoding: str = "",
    byte_length: int | None = None,
) -> Finding:
    return Finding(
        ftype=ftype,
        name=name,
        value=value,
        source=source,
        line=rules.line_number(text, start),
        context=rules.context_for(text, start, end),
        confidence=confidence,
        encoding=encoding,
        byte_length=byte_length,
        notes=notes,
    )


def _scan_simple_patterns(
    text: str,
    source: str,
    patterns: list[tuple],
    ftype: str,
    base_confidence: float,
    *,
    use_group: int = 0,
    name: str | None = None,
    use_label_as_value: bool = False,
) -> list[Finding]:
    out: list[Finding] = []
    for pattern, label in patterns:
        for match in pattern.finditer(text):
            value = match.group(use_group) if use_group else match.group(0)
            if not value:
                continue
            out.append(
                _finding(
                    ftype=ftype,
                    name=name or label,
                    value=label if use_label_as_value else value.strip(),
                    source=source,
                    text=text,
                    start=match.start(),
                    end=match.end(),
                    confidence=base_confidence,
                    notes=label if label != value else "",
                )
            )
    return out


def _add_key_finding(
    out: list[Finding],
    *,
    text: str,
    source: str,
    start: int,
    end: int,
    name: str,
    raw_value: str,
    encoding_hint: str | None = None,
    confidence_floor: float = 0.0,
    require_keyword: bool = False,
) -> None:
    if not raw_value or len(raw_value) > 500:
        return
    context = rules.context_for(text, start, end)
    # Do not let the matched identifier satisfy the crypto-context check by
    # itself (a property named "key" is not evidence of cryptography).
    if name:
        context = context.replace(name, " ")
    info = rules.analyse_value(name, raw_value, encoding_hint=encoding_hint, context=context)
    if not info.get("plausible", True):
        return
    if require_keyword and not info.get("keyword_hit", False):
        return
    if float(info["confidence"]) < 0.25 and not info.get("keyword_hit", False):
        return
    out.append(
        _finding(
            ftype=str(info["ftype"]),
            name=name,
            value=str(info["value"]),
            source=source,
            text=text,
            start=start,
            end=end,
            confidence=max(confidence_floor, float(info["confidence"])),
            notes=str(info["notes"]),
            encoding=str(info["encoding"]),
            byte_length=info["byte_length"] if isinstance(info["byte_length"], int) else None,
        )
    )


_ASSIGN_BEFORE_RE = re.compile(
    rf"(?P<name>{rules.KEY_NAME})\s*[:=]\s*$",
    re.I,
)


def _infer_name(text: str, start: int) -> str:
    window = text[max(0, start - 160):start]
    matches = list(_ASSIGN_BEFORE_RE.finditer(window))
    return matches[-1].group("name") if matches else "bytes_call"


def scan_text(text: str, source: str) -> list[Finding]:
    """Scan one JS/text document and return findings (not deduplicated)."""
    out: list[Finding] = []

    out.extend(
        _scan_simple_patterns(
            text, source, rules.ALGORITHMS, "algorithm", 0.74, use_label_as_value=True
        )
    )
    out.extend(
        _scan_simple_patterns(
            text, source, rules.MODES, "mode", 0.64, use_label_as_value=True
        )
    )
    out.extend(
        _scan_simple_patterns(
            text, source, rules.LIBRARIES, "library", 0.84, use_label_as_value=True
        )
    )
    out.extend(_scan_simple_patterns(text, source, rules.ENVELOPE_FIELDS, "envelope", 0.78))

    # Endpoints and JWT-looking tokens.
    for pattern, label in rules.INSTANCE_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            if not value:
                continue
            value = value.rstrip(".,;)]}")
            if not value:
                continue
            if label == "URL" and not rules.is_useful_endpoint(value, label, source):
                continue
            ftype = "jwt" if label == "JWT" else "endpoint"
            confidence = 0.88 if label == "JWT" else 0.52
            out.append(
                _finding(
                    ftype=ftype,
                    name=label,
                    value=value.strip(),
                    source=source,
                    text=text,
                    start=match.start(),
                    end=match.end(),
                    confidence=confidence,
                )
            )

    # Key/IV/salt assignments and object properties.
    for match in rules.assign_re.finditer(text):
        _add_key_finding(
            out,
            text=text,
            source=source,
            start=match.start(),
            end=match.end(),
            name=match.group("name"),
            raw_value=match.group("value"),
            require_keyword=True,
        )

    # Quoted keys in JSON-ish config: {"aes-key": "..."}
    for match in rules.quoted_assign_re.finditer(text):
        _add_key_finding(
            out,
            text=text,
            source=source,
            start=match.start(),
            end=match.end(),
            name=match.group("name").strip(),
            raw_value=match.group("value"),
            require_keyword=True,
        )

    # CryptoJS.enc.*.parse("...")
    enc_map = {"utf8": "utf8", "hex": "hex", "base64": "base64", "latin1": "latin1"}
    for match in rules.crypto_parse_re.finditer(text):
        _add_key_finding(
            out,
            text=text,
            source=source,
            start=match.start(),
            end=match.end(),
            name=match.group("name"),
            raw_value=match.group("value"),
            encoding_hint=enc_map.get(match.group("enc").lower()),
        )

    # Buffer.from / atob / Uint8Array.from / new Uint8Array("...")
    for match in rules.bytes_call_re.finditer(text):
        fn = match.group("fn").lower().replace(" ", "")
        tail = (match.group("tail") or "").lower()
        hint = "utf8"
        if fn == "atob" or "base64" in tail:
            hint = "base64"
        elif "hex" in tail:
            hint = "hex"
        name = _infer_name(text, match.start())
        _add_key_finding(
            out,
            text=text,
            source=source,
            start=match.start(),
            end=match.end(),
            name=name,
            raw_value=match.group("value"),
            encoding_hint=hint,
            confidence_floor=0.58,
        )

    # CryptoJS.AES.encrypt(data, "literal-key")
    for match in rules.aes_call_key_re.finditer(text):
        _add_key_finding(
            out,
            text=text,
            source=source,
            start=match.start(),
            end=match.end(),
            name="aes_call_key",
            raw_value=match.group("value"),
            confidence_floor=0.62,
        )

    # const key = new Uint8Array([1, 2, 3, ...])
    for match in rules.uint8_array_re.finditer(text):
        try:
            values = [int(part) for part in match.group("value").replace("\n", " ").split(",") if part.strip()]
        except ValueError:
            continue
        if not values or any(v < 0 or v > 255 for v in values):
            continue
        raw = bytes(values)
        context = rules.context_for(text, match.start(), match.end())
        info = rules.analyse_value(match.group("name"), raw.decode("latin1"), encoding_hint="utf8", context=context)
        out.append(
            _finding(
                ftype=str(info["ftype"]),
                name=match.group("name"),
                value=" ".join(f"{v:02x}" for v in values),
                source=source,
                text=text,
                start=match.start(),
                end=match.end(),
                confidence=max(0.65, float(info["confidence"])),
                notes="byte array; " + str(info["notes"]),
                encoding="bytes",
                byte_length=len(values),
            )
        )

    # High-entropy string literals near crypto context (lower confidence).
    seen_values = {f.value for f in out if f.ftype in KEY_TYPES}
    entropy_added = 0
    for match in rules.iter_quoted_strings(text):
        if entropy_added >= 60:
            break
        value = match.group("value")
        if value in seen_values or len(value) > 128:
            continue
        if not re.fullmatch(r"[A-Za-z0-9+/=_-]{16,128}", value):
            continue
        if re.match(r"^(?:https?://|//|/|\.{1,2}/|[A-Za-z]:[\\/])", value):
            continue
        if re.search(r"\s", value):
            continue
        if rules.is_identifier_like(value):
            continue
        # Short pure-alphanumeric values are almost always identifiers or
        # human labels (for example "PivotStyleMedium4"), not opaque keys.
        # Real key material that lacks Base64 punctuation is at least 24
        # characters long (hex keys are 32+ characters).
        if re.fullmatch(r"[A-Za-z0-9]+", value) and len(value) < 24:
            continue
        proximity = text[max(0, match.start() - 200): min(len(text), match.end() + 200)]
        if not rules.crypto_context_re.search(proximity):
            continue
        # Analytics/telemetry identifiers (for example a checkout metrics
        # "key" sent with sendBeacon) are not encryption keys.
        if rules.telemetry_context_re.search(proximity) and not rules.strong_crypto_context_re.search(proximity):
            continue
        if rules.shannon_entropy(value) < 3.5:
            continue
        plausible, _reason = rules.is_plausible_secret(
            "candidate", value, context=proximity
        )
        if not plausible:
            continue
        info = rules.analyse_value("candidate", value, context=proximity)
        byte_length = info["byte_length"]
        # Unnamed high-entropy fallbacks are noisy: only surface lengths that
        # are actually used for symmetric keys/HMACs. This drops 12- and
        # 20-byte hashes and database identifiers that sit near crypto code.
        if not isinstance(byte_length, int) or byte_length not in {16, 24, 32, 48, 64}:
            continue
        out.append(
            _finding(
                ftype=str(info["ftype"]),
                name="high_entropy_literal",
                value=str(info["value"]),
                source=source,
                text=text,
                start=match.start(),
                end=match.end(),
                confidence=min(0.60, float(info["confidence"])),
                notes="high-entropy literal near crypto context",
                encoding=str(info["encoding"]),
                byte_length=info["byte_length"] if isinstance(info["byte_length"], int) else None,
            )
        )
        entropy_added += 1
        seen_values.add(value)

    return out


def _is_source_map(source: str) -> bool:
    lowered = source.lower()
    return ".map ::" in lowered or lowered.endswith(".map")


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    # Source maps repeat values that are already present in the shipped
    # bundle. Keep the bundle copy so a scan does not report the same key or
    # library once per original source file.
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.ftype, f.name.lower(), f.value), []).append(f)

    selected: list[Finding] = []
    for group in groups.values():
        non_map = [f for f in group if not _is_source_map(f.source)]
        if non_map:
            selected.extend(non_map)
            continue
        best = max(group, key=lambda f: f.confidence)
        best.occurrences = sum(f.occurrences for f in group)
        selected.append(best)

    merged: dict[tuple[str, str, str, str], Finding] = {}
    for f in selected:
        key = (f.ftype, f.name.lower(), f.value, f.source)
        existing = merged.get(key)
        if existing is None:
            f.lines = [f.line]
            merged[key] = f
            continue
        existing.occurrences += f.occurrences
        if f.line not in existing.lines and len(existing.lines) < 100:
            existing.lines.append(f.line)
        if f.confidence > existing.confidence:
            existing.confidence = f.confidence
        if f.notes and f.notes not in existing.notes:
            existing.notes = (existing.notes + "; " + f.notes).strip("; ")

    # Default order is by investigative value, not raw confidence alone.
    # Bundled libraries/vendors otherwise bury real embedded keys below
    # generic "CryptoJS/WebCrypto present" and algorithm-name noise. Within
    # each tier, higher confidence still wins.
    type_order = {
        "private_key": 0, "key_material": 1, "hmac_key": 2, "salt": 3,
        "iv": 4, "token_seed": 5, "jwt": 6, "envelope": 7, "endpoint": 8,
        "algorithm": 9, "mode": 10, "library": 11,
    }

    def priority_tier(finding: Finding) -> int:
        if finding.ftype == "private_key":
            return 0
        if finding.ftype in KEY_TYPES:
            # Public site keys and placeholders are capped at low confidence;
            # keep them visible, but below credible key material.
            return 1 if finding.confidence >= 0.60 else 5
        if finding.ftype == "jwt":
            return 2
        if finding.ftype == "envelope":
            return 3
        if finding.ftype == "endpoint":
            return 4
        if finding.ftype == "algorithm":
            return 6
        if finding.ftype == "mode":
            return 7
        if finding.ftype == "library":
            return 8
        return 9

    return sorted(
        merged.values(),
        key=lambda f: (
            priority_tier(f),
            -f.confidence,
            type_order.get(f.ftype, 99),
            f.source,
            f.line,
        ),
    )


def build_stats(findings: list[Finding], sources: list[str], errors: list[str]) -> dict:
    counts = Counter(f.ftype for f in findings)
    unique = lambda t: sorted({f.value for f in findings if f.ftype == t})
    return {
        "findings": len(findings),
        "sources": len(sources),
        "errors": len(errors),
        "high_confidence": sum(1 for f in findings if f.confidence >= 0.75),
        "counts": dict(sorted(counts.items())),
        "algorithms": unique("algorithm"),
        "modes": unique("mode"),
        "libraries": unique("library"),
        "key_material": sum(1 for f in findings if f.ftype in KEY_TYPES),
        "endpoints": len({f.value for f in findings if f.ftype == "endpoint"}),
        "envelopes": unique("envelope"),
    }


def scan_documents(
    documents: Iterable[SourceDocument],
    *,
    project: str = "",
    errors: list[str] | None = None,
) -> ScanReport:
    all_findings: list[Finding] = []
    sources: list[str] = []
    error_list = list(errors or [])

    for doc in documents:
        sources.append(doc.source)
        try:
            all_findings.extend(scan_text(doc.text, doc.source))
        except Exception as exc:  # keep a bad file from killing a multi-target scan
            error_list.append(f"{doc.source}: {exc}")

    findings = dedupe(all_findings)
    return ScanReport(
        project=project or "scan",
        generated_at=ScanReport.now(),
        findings=findings,
        sources=sources,
        errors=error_list,
        stats=build_stats(findings, sources, error_list),
    )
