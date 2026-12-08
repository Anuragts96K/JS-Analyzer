"""URL fetching and source discovery for JS Analyzer."""
from __future__ import annotations

import base64
import gzip
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass

from .models import SourceDocument

USER_AGENT = "JS-Analyzer/1.0 (local authorized crypto recon)"
MAX_BYTES = 15_000_000

# Set JSANALYZER_PUBLIC_MODE=1 (the Render blueprint does) when the scanner is
# exposed as a hosted service, so it cannot be used to fetch loopback/private
# addresses. Local runs leave it unset and may scan local targets.
_PUBLIC_MODE = os.environ.get("JSANALYZER_PUBLIC_MODE", "").strip().lower() in {"1", "true", "yes"}


def _blocked_public_url(url: str) -> str:
    """Return an error string if public-mode fetching should block this URL."""
    if not _PUBLIC_MODE:
        return ""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return f"blocked non-http(s) URL in public mode: {url}"
    host = (parsed.hostname or "").lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return f"blocked local hostname in public mode: {url}"
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except Exception:
        return ""  # Let the fetch itself surface the DNS error.
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except Exception:
            continue
        if not address.is_global:
            return f"blocked non-public address in public mode: {url}"
    return ""

SCRIPT_TAG_RE = re.compile(r"<script\b(?P<attrs>[^>]*)>(?P<body>[\s\S]*?)</script>", re.I)
SRC_RE = re.compile(r"\bsrc\s*=\s*(?P<q>['\"])(?P<url>.*?)(?P=q)", re.I)
TYPE_RE = re.compile(r"\btype\s*=\s*(?P<q>['\"])(?P<type>.*?)(?P=q)", re.I)
SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"`]+)", re.I)


@dataclass
class FetchResult:
    url: str
    status: int = 0
    content_type: str = ""
    text: str = ""
    error: str = ""
    truncated: bool = False


def _decode_body(raw: bytes, content_type: str) -> str:
    charset = "utf-8"
    match = re.search(r"charset=([\w.-]+)", content_type or "", re.I)
    if match:
        charset = match.group(1)
    try:
        return raw.decode(charset, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def fetch_url(url: str, *, timeout: float = 20.0, insecure: bool = False) -> FetchResult:
    """Fetch one URL. Never raises; returns a FetchResult with an error string."""
    blocked = _blocked_public_url(url)
    if blocked:
        return FetchResult(url=url, error=blocked)
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/javascript,text/javascript,application/json,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        },
    )
    context = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            raw = response.read(MAX_BYTES + 1)
            truncated = len(raw) > MAX_BYTES
            if truncated:
                raw = raw[:MAX_BYTES]
            encoding = (response.headers.get("Content-Encoding") or "").lower()
            if "gzip" in encoding:
                raw = gzip.decompress(raw)
            elif "deflate" in encoding:
                try:
                    raw = zlib.decompress(raw)
                except zlib.error:
                    raw = zlib.decompress(raw, -zlib.MAX_WBITS)
            text = _decode_body(raw, response.headers.get("Content-Type") or "")
            return FetchResult(
                url=response.geturl() or url,
                status=getattr(response, "status", 200),
                content_type=response.headers.get("Content-Type") or "",
                text=text,
                truncated=truncated,
            )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(4096).decode("utf-8", "replace")
        except Exception:
            pass
        suffix = f" | {body[:200]}" if body else ""
        return FetchResult(url=url, status=exc.code, error=f"HTTP {exc.code} {exc.reason}{suffix}")
    except Exception as exc:
        return FetchResult(url=url, error=f"{type(exc).__name__}: {exc}")


def resolve_url(base: str, candidate: str) -> str:
    candidate = candidate.strip()
    if not candidate or candidate.startswith(("data:", "javascript:", "#")):
        return ""
    return urllib.parse.urljoin(base, candidate)


def extract_html(html: str, base_url: str, *, include_inline: bool = True) -> tuple[list[str], list[SourceDocument]]:
    """Return (script URLs, inline script documents) from HTML."""
    script_urls: list[str] = []
    inline_docs: list[SourceDocument] = []
    for index, match in enumerate(SCRIPT_TAG_RE.finditer(html), start=1):
        attrs = match.group("attrs") or ""
        body = match.group("body") or ""
        src_match = SRC_RE.search(attrs)
        if src_match:
            resolved = resolve_url(base_url, src_match.group("url"))
            if resolved and resolved not in script_urls:
                script_urls.append(resolved)
            continue
        if not include_inline or not body.strip():
            continue
        type_match = TYPE_RE.search(attrs)
        script_type = (type_match.group("type") if type_match else "").lower()
        if script_type and any(x in script_type for x in ("json", "template", "text/plain")):
            continue
        inline_docs.append(
            SourceDocument(
                source=f"{base_url}#inline-{index}",
                text=body,
                kind="inline-script",
                url=base_url,
            )
        )
    return script_urls, inline_docs


def blank_inline_scripts(html: str) -> str:
    """Replace inline <script> bodies with spaces, keeping line numbers intact.

    Inline bodies are scanned as their own documents, so scanning them again as
    part of the raw HTML would double-report every finding inside them.
    """

    def repl(match: re.Match[str]) -> str:
        body = match.group("body") or ""
        if not body.strip():
            return match.group(0)
        blanked = re.sub(r"[^\n]", " ", body)
        start = match.start("body") - match.start(0)
        end = match.end("body") - match.start(0)
        whole = match.group(0)
        return whole[:start] + blanked + whole[end:]

    return SCRIPT_TAG_RE.sub(repl, html)


def extract_source_maps(js_text: str, base_url: str) -> list[str]:
    urls: list[str] = []
    for match in SOURCE_MAP_RE.finditer(js_text):
        resolved = resolve_url(base_url, match.group(1))
        if resolved and resolved not in urls:
            urls.append(resolved)
    return urls


def parse_source_map(text: str, source_label: str) -> list[SourceDocument]:
    try:
        data = json.loads(text)
    except Exception:
        return []
    contents = data.get("sourcesContent")
    names = data.get("sources") or []
    if not isinstance(contents, list):
        return []
    docs: list[SourceDocument] = []
    for index, content in enumerate(contents):
        if not isinstance(content, str) or not content.strip():
            continue
        name = names[index] if index < len(names) else f"source-{index}"
        docs.append(
            SourceDocument(
                source=f"{source_label} :: {name}",
                text=content,
                kind="source-map",
                url=source_label,
            )
        )
    return docs


def parse_har(text: str) -> tuple[list[SourceDocument], list[str]]:
    docs: list[SourceDocument] = []
    errors: list[str] = []
    try:
        data = json.loads(text)
    except Exception as exc:
        return docs, [f"HAR parse failed: {exc}"]

    entries = data.get("log", {}).get("entries", [])
    if not isinstance(entries, list):
        return docs, ["HAR has no log.entries array"]

    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        url = request.get("url") or f"har-entry-{index}"
        post_data = (request.get("postData") or {}).get("text")
        if isinstance(post_data, str) and post_data.strip():
            docs.append(SourceDocument(source=f"{url} [request]", text=post_data, kind="har-request", url=url))
        content = response.get("content") or {}
        body = content.get("text")
        if isinstance(body, str) and body.strip():
            if content.get("encoding") == "base64":
                try:
                    body = base64.b64decode(body).decode("utf-8", "replace")
                except Exception as exc:
                    errors.append(f"{url}: HAR body base64 decode failed: {exc}")
                    body = ""
            if body:
                docs.append(SourceDocument(source=f"{url} [response]", text=body, kind="har-response", url=url))
    return docs, errors


def _looks_like_html(text: str, content_type: str) -> bool:
    return "text/html" in content_type.lower() or bool(
        re.search(r"<html\b|<script\b|<body\b", text[:4000], re.I)
    )


def collect_from_url(url: str, options: dict | None = None) -> tuple[list[SourceDocument], list[str]]:
    opts = options or {}
    timeout = float(opts.get("timeout", 20))
    insecure = bool(opts.get("insecure", False))
    include_inline = bool(opts.get("include_inline", True))
    include_maps = bool(opts.get("include_source_maps", True))
    include_external = bool(opts.get("include_external", True))
    max_scripts = int(opts.get("max_scripts", 40))

    docs: list[SourceDocument] = []
    errors: list[str] = []
    page = fetch_url(url, timeout=timeout, insecure=insecure)
    if page.error:
        return docs, [f"{url}: {page.error}"]
    if page.truncated:
        errors.append(f"{url}: response truncated at {MAX_BYTES} bytes")

    content_type = page.content_type.lower()
    path = urllib.parse.urlparse(page.url).path.lower()
    text = page.text

    # Direct source map
    if path.endswith(".map") or (content_type.startswith("application/json") and '"sourcesContent"' in text[:5000]):
        docs.extend(parse_source_map(text, page.url))
        if not docs:
            errors.append(f"{page.url}: source map had no sourcesContent")
        return docs, errors

    # HAR
    if path.endswith(".har") or (content_type.startswith("application/json") and '"entries"' in text[:5000]):
        har_docs, har_errors = parse_har(text)
        docs.extend(har_docs)
        errors.extend(f"{page.url}: {e}" for e in har_errors)
        if har_docs:
            return docs, errors

    if _looks_like_html(text, content_type):
        docs.append(
            SourceDocument(
                source=page.url,
                text=blank_inline_scripts(text),
                kind="html",
                url=page.url,
            )
        )
        scripts, inline_docs = extract_html(text, page.url, include_inline=include_inline)
        docs.extend(inline_docs)

        selected = scripts
        if not include_external:
            origin = urllib.parse.urlparse(page.url).netloc
            selected = [s for s in scripts if urllib.parse.urlparse(s).netloc in ("", origin)]
        selected = selected[:max_scripts]
        if len(scripts) > max_scripts:
            errors.append(f"{page.url}: script limit reached ({max_scripts}); skipped {len(scripts) - max_scripts}")

        for script_url in selected:
            child = fetch_url(script_url, timeout=timeout, insecure=insecure)
            if child.error:
                errors.append(f"{script_url}: {child.error}")
                continue
            docs.append(SourceDocument(source=child.url, text=child.text, kind="script", url=child.url))
            if include_maps:
                for map_url in extract_source_maps(child.text, child.url):
                    map_fetch = fetch_url(map_url, timeout=timeout, insecure=insecure)
                    if map_fetch.error:
                        errors.append(f"{map_url}: {map_fetch.error}")
                        continue
                    docs.extend(parse_source_map(map_fetch.text, map_url))
        return docs, errors

    # Plain JS / JSON / text
    docs.append(SourceDocument(source=page.url, text=text, kind="script", url=page.url))
    if include_maps:
        for map_url in extract_source_maps(text, page.url):
            map_fetch = fetch_url(map_url, timeout=timeout, insecure=insecure)
            if map_fetch.error:
                errors.append(f"{map_url}: {map_fetch.error}")
                continue
            docs.extend(parse_source_map(map_fetch.text, map_url))
    return docs, errors
