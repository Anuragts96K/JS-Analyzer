/* JS Analyzer — UI controller.
 * Uses the Python backend (/api/scan) when one is reachable (local server or a
 * deployed backend). On static hosting such as GitHub Pages, where there is no
 * backend, it falls back to the browser-side scanner in scanner.js so the
 * hosted page still works without installing anything.
 */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const state = {
    files: [],          // { name, content }
    report: null,
    filterType: "",
    filterText: "",
    minConf: 0,
    backendAvailable: null,
    backendBase: null,
  };

  const els = {
    project: $("project"),
    urls: $("urls"),
    drop: $("drop"),
    pickFiles: $("pickFiles"),
    pickDir: $("pickDir"),
    fileInput: $("fileInput"),
    dirInput: $("dirInput"),
    fileList: $("fileList"),
    includeInline: $("includeInline"),
    includeMaps: $("includeMaps"),
    includeExternal: $("includeExternal"),
    insecure: $("insecure"),
    timeout: $("timeout"),
    maxScripts: $("maxScripts"),
    scanBtn: $("scanBtn"),
    clearBtn: $("clearBtn"),
    status: $("status"),
    empty: $("empty"),
    resultsView: $("resultsView"),
    summary: $("summary"),
    search: $("search"),
    typeFilter: $("typeFilter"),
    minConf: $("minConf"),
    minConfOut: $("minConfOut"),
    findings: $("findings"),
    noResults: $("noResults"),
    errors: $("errors"),
    exportJson: $("exportJson"),
    exportMd: $("exportMd"),
    modal: $("modal"),
    modalTitle: $("modalTitle"),
    modalBody: $("modalBody"),
    modalClose: $("modalClose"),
  };

  const TYPE_LABELS = {
    algorithm: "Algorithm",
    mode: "Mode",
    library: "Library",
    envelope: "Envelope",
    key_material: "Key",
    iv: "IV / nonce",
    salt: "Salt",
    hmac_key: "HMAC key",
    private_key: "Private key",
    token_seed: "Token seed",
    endpoint: "Endpoint",
    jwt: "JWT",
  };

  const SCAN_EXT = new Set([
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".html", ".htm", ".har", ".json", ".map", ".txt",
  ]);

  function setStatus(message, kind) {
    els.status.textContent = message || "";
    els.status.className = "status" + (kind ? " " + kind : "");
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function shorten(value, limit) {
    const oneLine = String(value).replace(/\s+/g, " ").trim();
    return oneLine.length > limit ? oneLine.slice(0, limit) + "…" : oneLine;
  }

  function extensionOf(name) {
    const dot = name.lastIndexOf(".");
    return dot === -1 ? "" : name.slice(dot).toLowerCase();
  }

  // ------------------------------------------------------------------
  // File selection
  // ------------------------------------------------------------------

  function addFiles(fileList) {
    const incoming = Array.from(fileList || []);
    if (!incoming.length) return;

    let pending = incoming.length;
    const loaded = [];

    incoming.forEach((file) => {
      const ext = extensionOf(file.name);
      if (ext && !SCAN_EXT.has(ext)) {
        setStatus(`Skipped ${file.name}: unsupported extension`, "bad");
        if (--pending === 0) finish();
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        loaded.push({ name: file.name, content: String(reader.result || "") });
        if (--pending === 0) finish();
      };
      reader.onerror = () => {
        setStatus(`Could not read ${file.name}`, "bad");
        if (--pending === 0) finish();
      };
      reader.readAsText(file, "utf-8");
    });

    function finish() {
      state.files.push(...loaded);
      renderFileList();
      setStatus(`${state.files.length} file(s) ready`, "ok");
    }
  }

  function renderFileList() {
    els.fileList.innerHTML = "";
    state.files.forEach((file, index) => {
      const chip = document.createElement("div");
      chip.className = "file-chip";
      chip.innerHTML =
        `<b title="${escapeHtml(file.name)}">${escapeHtml(file.name)}</b>` +
        `<span>${Math.max(1, Math.round(file.content.length / 1024))} KB</span>` +
        `<button type="button" data-index="${index}" title="Remove">×</button>`;
      chip.querySelector("button").addEventListener("click", () => {
        state.files.splice(index, 1);
        renderFileList();
      });
      els.fileList.appendChild(chip);
    });
  }

  // ------------------------------------------------------------------
  // Scan
  // ------------------------------------------------------------------

  function collectUrls() {
    return els.urls.value
      .split(/\s+/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  // ------------------------------------------------------------------
  // Backend detection + browser-side fallback (static hosting)
  // ------------------------------------------------------------------

  const MAX_BROWSER_BYTES = 15_000_000;

  // Public deployments: set this to the deployed backend URL (for example the
  // Render service URL) so the hosted page can scan URLs server-side. It can
  // also be supplied per visitor with ?api=https://your-backend.example/
  const HOSTED_API_BASE = "";

  function normalizeApiBase(value) {
    try {
      const url = new URL(String(value || "").trim());
      if (!["http:", "https:"].includes(url.protocol)) return "";
      if (url.protocol === "http:" && !["localhost", "127.0.0.1", "::1"].includes(url.hostname)) return "";
      if (!url.pathname.endsWith("/")) url.pathname += "/";
      url.search = "";
      url.hash = "";
      return url.toString();
    } catch {
      return "";
    }
  }

  function configuredApiBase() {
    try {
      const fromQuery = new URLSearchParams(window.location.search).get("api");
      if (fromQuery) {
        const normalized = normalizeApiBase(fromQuery);
        // Apply only to this visit; do not persist a backend from a shared
        // link, so later file scans are not silently redirected elsewhere.
        if (normalized) return normalized;
      }
    } catch {
      // Ignore malformed query strings.
    }
    try {
      const stored = window.localStorage.getItem("jsanalyzer.apiBase");
      if (stored) return normalizeApiBase(stored);
    } catch {
      // Ignore unavailable storage.
    }
    if (window.JSANALYZER_API_BASE) return normalizeApiBase(window.JSANALYZER_API_BASE);
    return HOSTED_API_BASE ? normalizeApiBase(HOSTED_API_BASE) : "";
  }

  function backendBaseUrl() {
    if (!window.location || !window.location.href || window.location.protocol === "file:") return null;
    const localHosts = ["127.0.0.1", "localhost", "::1"];
    if (localHosts.includes(window.location.hostname)) {
      return new URL("/", window.location.origin);
    }
    return new URL(".", window.location.href);
  }

  function fetchWithTimeout(url, options = {}, timeoutSeconds = 20) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1, Number(timeoutSeconds) || 20) * 1000);
    return fetch(url, { ...options, signal: controller.signal }).finally(() => clearTimeout(timer));
  }

  async function probeBackend(base, timeoutSeconds = 3) {
    if (!base) return false;
    try {
      const response = await fetchWithTimeout(new URL("api/health", base), { headers: { Accept: "application/json" } }, timeoutSeconds);
      const data = JSON.parse(await response.text());
      return Boolean(response.ok && data && data.ok === true);
    } catch {
      return false;
    }
  }

  async function resolveBackendBase() {
    if (state.backendAvailable !== null) return state.backendBase;
    const candidates = [];
    const configured = configuredApiBase();
    // A configured hosted backend may be asleep (for example Render free);
    // give it longer to wake instead of immediately falling back to CORS mode.
    if (configured) candidates.push({ url: configured, timeoutSeconds: 20, attempts: 3 });
    const sameOrigin = backendBaseUrl();
    if (sameOrigin && !candidates.some((candidate) => candidate.url === sameOrigin.toString())) {
      candidates.push({ url: sameOrigin.toString(), timeoutSeconds: 3, attempts: 1 });
    }

    state.backendBase = null;
    for (const candidate of candidates) {
      for (let attempt = 0; attempt < (candidate.attempts || 1) && !state.backendBase; attempt += 1) {
        if (await probeBackend(candidate.url, candidate.timeoutSeconds)) {
          state.backendBase = candidate.url;
        }
      }
      if (state.backendBase) break;
    }
    state.backendAvailable = Boolean(state.backendBase);
    return state.backendBase;
  }

  async function backendAvailable() {
    return Boolean(await resolveBackendBase());
  }

  function resolveBrowserUrl(base, candidate) {
    const value = String(candidate || "").trim();
    if (!value || /^(data:|javascript:|#)/i.test(value)) return "";
    try {
      return new URL(value, base).toString();
    } catch {
      return "";
    }
  }

  function parseSourceMapClient(text, label) {
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      return [];
    }
    if (!Array.isArray(data.sourcesContent)) return [];
    const names = Array.isArray(data.sources) ? data.sources : [];
    const docs = [];
    data.sourcesContent.forEach((content, index) => {
      if (typeof content !== "string" || !content.trim()) return;
      docs.push({ source: `${label} :: ${names[index] || `source-${index}`}`, text: content });
    });
    return docs;
  }

  function decodeBase64Text(value) {
    const binary = atob(String(value).replace(/\s+/g, ""));
    const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  }

  function parseHarClient(text, label, errors) {
    let data;
    try {
      data = JSON.parse(text);
    } catch (error) {
      errors.push(`${label}: HAR parse failed: ${error.message}`);
      return [];
    }
    const entries = data && data.log && Array.isArray(data.log.entries) ? data.log.entries : [];
    const docs = [];
    entries.forEach((entry, index) => {
      if (!entry || typeof entry !== "object") return;
      const url = (entry.request && entry.request.url) || `har-entry-${index + 1}`;
      const postText = entry.request && entry.request.postData && entry.request.postData.text;
      if (typeof postText === "string" && postText.trim()) {
        docs.push({ source: `${url} [request]`, text: postText });
      }
      const content = entry.response && entry.response.content ? entry.response.content : {};
      let body = content.text;
      if (typeof body === "string" && body.trim()) {
        if (content.encoding === "base64") {
          try {
            body = decodeBase64Text(body);
          } catch (error) {
            errors.push(`${url}: HAR body base64 decode failed: ${error.message}`);
            body = "";
          }
        }
        if (body) docs.push({ source: `${url} [response]`, text: body });
      }
    });
    return docs;
  }

  function documentsFromTextFile(file, errors) {
    const name = file.name || "uploaded-file";
    const content = String(file.content || "");
    const lower = name.toLowerCase();
    if (lower.endsWith(".har")) return parseHarClient(content, name, errors);
    if (lower.endsWith(".map")) return parseSourceMapClient(content, name);
    if (lower.endsWith(".json")) {
      if (content.slice(0, 5000).includes('"sourcesContent"')) {
        const docs = parseSourceMapClient(content, name);
        if (docs.length) return docs;
      }
      if (content.slice(0, 5000).includes('"entries"')) return parseHarClient(content, name, errors);
    }
    return [{ source: name, text: content }];
  }

  function blankInlineScriptsClient(html) {
    return html.replace(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi, (whole, attrs, body) => {
      if (!body.trim()) return whole;
      return `<script${attrs}>${body.replace(/[^\n]/g, " ")}</script>`;
    });
  }

  function extractHtmlClient(html, baseUrl, includeInline) {
    const scripts = [];
    const inline = [];
    let index = 0;
    for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      index += 1;
      const attrs = match[1] || "";
      const body = match[2] || "";
      const srcMatch = attrs.match(/\bsrc\s*=\s*(['"])(.*?)\1/i);
      if (srcMatch) {
        const resolved = resolveBrowserUrl(baseUrl, srcMatch[2]);
        if (resolved && !scripts.includes(resolved)) scripts.push(resolved);
        continue;
      }
      if (!includeInline || !body.trim()) continue;
      const typeMatch = attrs.match(/\btype\s*=\s*(['"])(.*?)\1/i);
      const scriptType = typeMatch ? typeMatch[2].toLowerCase() : "";
      if (scriptType && (scriptType.includes("json") || scriptType.includes("template") || scriptType.includes("text/plain"))) continue;
      inline.push({ source: `${baseUrl}#inline-${index}`, text: body });
    }
    return { scripts, inline };
  }

  function sourceMapUrlsClient(text, baseUrl) {
    const urls = [];
    for (const match of text.matchAll(/\/\/[#@]\s*sourceMappingURL=([^\s'"`]+)/gi)) {
      const resolved = resolveBrowserUrl(baseUrl, match[1]);
      if (resolved && !urls.includes(resolved)) urls.push(resolved);
    }
    return urls;
  }

  async function fetchTextInBrowser(url, timeoutSeconds, errors, label) {
    let response;
    try {
      response = await fetchWithTimeout(
        url,
        {
          mode: "cors",
          credentials: "omit",
          headers: { Accept: "text/html,application/javascript,text/javascript,application/json,*/*;q=0.8" },
        },
        timeoutSeconds
      );
    } catch (error) {
      const hint =
        error && error.name === "TypeError"
          ? " (browser mode: the target may block cross-origin reads; upload the files instead, or use the local/downloaded version or a deployed backend for this URL)"
          : "";
      const prefix = error && error.name ? `${error.name}: ` : "";
      throw new Error(`${prefix}${error && error.message ? error.message : error}${hint}`);
    }
    if (!response.ok) throw new Error(`HTTP ${response.status} ${response.statusText}`.trim());
    let text = await response.text();
    if (text.length > MAX_BROWSER_BYTES) {
      errors.push(`${label || url}: response truncated in browser mode`);
      text = text.slice(0, MAX_BROWSER_BYTES);
    }
    return { url: response.url || url, contentType: response.headers.get("content-type") || "", text };
  }

  async function collectSourceMapsInBrowser(text, baseUrl, options, errors, docs) {
    if (!options.include_source_maps) return;
    for (const mapUrl of sourceMapUrlsClient(text, baseUrl)) {
      try {
        const fetched = await fetchTextInBrowser(mapUrl, options.timeout, errors, mapUrl);
        docs.push(...parseSourceMapClient(fetched.text, mapUrl));
      } catch (error) {
        errors.push(`${mapUrl}: ${error.message}`);
      }
    }
  }

  async function collectFromUrlInBrowser(rawUrl, options, errors) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      errors.push(`${rawUrl}: invalid URL`);
      return [];
    }
    if (!["http:", "https:"].includes(parsed.protocol)) {
      errors.push(`${rawUrl}: only http(s) URLs can be fetched in browser mode`);
      return [];
    }

    let page;
    try {
      page = await fetchTextInBrowser(parsed.toString(), options.timeout, errors, rawUrl);
    } catch (error) {
      errors.push(`${rawUrl}: ${error.message}`);
      return [];
    }

    const finalUrl = page.url;
    const text = page.text;
    let pathname = "";
    try {
      pathname = new URL(finalUrl).pathname.toLowerCase();
    } catch {
      pathname = "";
    }
    const contentType = page.contentType.toLowerCase();

    if (pathname.endsWith(".map") || (contentType.startsWith("application/json") && text.slice(0, 5000).includes('"sourcesContent"'))) {
      const docs = parseSourceMapClient(text, finalUrl);
      if (!docs.length) errors.push(`${finalUrl}: source map had no sourcesContent`);
      return docs;
    }
    if (pathname.endsWith(".har") || (contentType.startsWith("application/json") && text.slice(0, 5000).includes('"entries"'))) {
      return parseHarClient(text, finalUrl, errors);
    }

    const looksHtml = contentType.includes("text/html") || /<html\b|<script\b|<body\b/i.test(text.slice(0, 4000));
    if (looksHtml) {
      const docs = [{ source: finalUrl, text: blankInlineScriptsClient(text) }];
      const extracted = extractHtmlClient(text, finalUrl, options.include_inline);
      docs.push(...extracted.inline);

      let selected = extracted.scripts;
      if (!options.include_external) {
        let origin = "";
        try {
          origin = new URL(finalUrl).origin;
        } catch {
          origin = "";
        }
        selected = selected.filter((scriptUrl) => {
          try {
            return new URL(scriptUrl).origin === origin;
          } catch {
            return false;
          }
        });
      }
      if (extracted.scripts.length > options.max_scripts) {
        errors.push(`${finalUrl}: script limit reached (${options.max_scripts}); skipped ${extracted.scripts.length - options.max_scripts}`);
      }
      selected = selected.slice(0, options.max_scripts);

      for (const scriptUrl of selected) {
        let child;
        try {
          child = await fetchTextInBrowser(scriptUrl, options.timeout, errors, scriptUrl);
        } catch (error) {
          errors.push(`${scriptUrl}: ${error.message}`);
          continue;
        }
        docs.push({ source: child.url, text: child.text });
        await collectSourceMapsInBrowser(child.text, child.url, options, errors, docs);
      }
      return docs;
    }

    const docs = [{ source: finalUrl, text }];
    await collectSourceMapsInBrowser(text, finalUrl, options, errors, docs);
    return docs;
  }

  async function scanInBrowser(payload) {
    const errors = [];
    const docs = [];
    for (const file of payload.files || []) {
      if (file && file.content) docs.push(...documentsFromTextFile(file, errors));
    }
    for (const url of payload.urls || []) {
      docs.push(...(await collectFromUrlInBrowser(url, payload.options, errors)));
    }
    if (!window.JSAnalyzerScanner) throw new Error("Browser scanner failed to load (scanner.js missing)");
    if (!docs.length) {
      throw new Error(errors.length ? `No readable sources in browser mode. ${errors[0]}` : "No scan targets supplied");
    }
    return window.JSAnalyzerScanner.scanDocuments(docs, { project: payload.project, errors });
  }

  async function runScan() {
    const urls = collectUrls();
    if (!urls.length && !state.files.length) {
      setStatus("Add a URL or at least one file first.", "bad");
      return;
    }

    const payload = {
      project: els.project.value.trim() || "scan",
      urls,
      files: state.files,
      options: {
        include_inline: els.includeInline.checked,
        include_source_maps: els.includeMaps.checked,
        include_external: els.includeExternal.checked,
        insecure: els.insecure.checked,
        timeout: Number(els.timeout.value) || 20,
        max_scripts: Number(els.maxScripts.value) || 40,
      },
    };

    els.scanBtn.disabled = true;
    setStatus("Scanning… fetching and analyzing sources", "");

    try {
      let report;
      const backendBase = await resolveBackendBase();
      if (backendBase) {
        const response = await fetch(new URL("api/scan", backendBase), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await response.json();
        if (!response.ok || data.error) {
          throw new Error(data.error || `HTTP ${response.status}`);
        }
        report = data.report;
      } else {
        setStatus("Scanning in your browser… uploaded files stay on this device; URL fetching depends on CORS.", "");
        report = await scanInBrowser(payload);
      }
      state.report = report;
      state.filterType = "";
      state.filterText = "";
      state.minConf = 0;
      els.search.value = "";
      els.minConf.value = "0";
      els.minConfOut.textContent = "0.00";
      renderReport();
      setStatus(
        `Done: ${state.report.stats.findings} findings from ${state.report.stats.sources} source(s)`,
        "ok"
      );
    } catch (error) {
      setStatus(`Scan failed: ${error.message}`, "bad");
    } finally {
      els.scanBtn.disabled = false;
    }
  }

  // ------------------------------------------------------------------
  // Render
  // ------------------------------------------------------------------

  function renderReport() {
    const report = state.report;
    if (!report) return;

    els.empty.hidden = true;
    els.resultsView.hidden = false;

    renderSummary(report);
    renderTypeFilter(report);
    renderFindings();
    renderErrors(report);
  }

  function renderSummary(report) {
    const stats = report.stats || {};
    const pills = [];
    const push = (label, value, kind) => {
      pills.push(
        `<span class="pill${kind ? " " + kind : ""}">${escapeHtml(label)} <b>${escapeHtml(value)}</b></span>`
      );
    };

    push("Findings", stats.findings ?? 0);
    push("Sources", stats.sources ?? 0);
    push("High confidence", stats.high_confidence ?? 0, (stats.high_confidence ? "ok" : ""));
    push("Key material", stats.key_material ?? 0, (stats.key_material ? "warn" : ""));
    if (stats.algorithms?.length) push("Algorithms", stats.algorithms.join(", "));
    if (stats.modes?.length) push("Modes", stats.modes.join(", "));
    if (stats.libraries?.length) push("Libraries", stats.libraries.join(", "));
    if (stats.envelopes?.length) push("Envelope fields", stats.envelopes.join(", "));
    if (stats.endpoints) push("Endpoints", stats.endpoints);

    els.summary.innerHTML = pills.join("");
  }

  function renderTypeFilter(report) {
    const counts = {};
    for (const finding of report.findings) {
      counts[finding.ftype] = (counts[finding.ftype] || 0) + 1;
    }
    const options = Object.keys(counts)
      .sort((a, b) => (TYPE_LABELS[a] || a).localeCompare(TYPE_LABELS[b] || b))
      .map(
        (type) =>
          `<option value="${escapeHtml(type)}">${escapeHtml(TYPE_LABELS[type] || type)} (${counts[type]})</option>`
      )
      .join("");
    els.typeFilter.innerHTML = `<option value="">All types</option>${options}`;
    els.typeFilter.value = state.filterType;
  }

  function visibleFindings() {
    const report = state.report;
    if (!report) return [];
    const needle = state.filterText.toLowerCase();
    return report.findings.filter((finding) => {
      if (state.filterType && finding.ftype !== state.filterType) return false;
      if (finding.confidence < state.minConf) return false;
      if (!needle) return true;
      return [finding.name, finding.value, finding.source, finding.notes, finding.encoding]
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }

  function renderFindings() {
    const findings = visibleFindings();
    els.findings.innerHTML = "";
    els.noResults.hidden = findings.length > 0;

    for (const [index, finding] of findings.entries()) {
      const card = document.createElement("div");
      card.className = "finding";
      card.dataset.index = String(index);
      const label = TYPE_LABELS[finding.ftype] || finding.ftype;
      const meta = [
        finding.encoding ? `enc ${finding.encoding}` : "",
        finding.byte_length != null ? `${finding.byte_length} bytes` : "",
        finding.occurrences > 1 ? `${finding.occurrences}×` : "",
        finding.notes || "",
      ].filter(Boolean);

      card.innerHTML =
        `<span class="ftype ${escapeHtml(finding.ftype)}">${escapeHtml(label)}</span>` +
        `<div class="fmain">` +
        `<div class="fname">${escapeHtml(finding.name)}</div>` +
        `<div class="fvalue">${escapeHtml(shorten(finding.value, 220))}</div>` +
        `<div class="fmeta">` +
        `<span title="${escapeHtml(finding.source)}">${escapeHtml(shorten(finding.source, 90))}</span>` +
        `<span>line ${escapeHtml(finding.line)}</span>` +
        meta.map((item) => `<span>${escapeHtml(shorten(item, 70))}</span>`).join("") +
        `</div></div>` +
        `<div class="fconf">` +
        `<span class="confnum">${finding.confidence.toFixed(2)}</span>` +
        `<span class="bar"><i style="width:${Math.round(finding.confidence * 100)}%"></i></span>` +
        `</div>`;

      card.addEventListener("click", () => openFinding(finding));
      els.findings.appendChild(card);
    }
  }

  function renderErrors(report) {
    const errors = report.errors || [];
    if (!errors.length) {
      els.errors.textContent = "";
      return;
    }
    const shown = errors.slice(0, 20).map((error) => "• " + error);
    if (errors.length > 20) shown.push(`… and ${errors.length - 20} more`);
    els.errors.textContent = shown.join("\n");
  }

  function openFinding(finding) {
    const label = TYPE_LABELS[finding.ftype] || finding.ftype;
    els.modalTitle.textContent = `${label} — ${finding.name}`;

    const rows = [
      ["Type", finding.ftype],
      ["Name", finding.name],
      ["Value", finding.value],
      ["Encoding", finding.encoding || "—"],
      ["Byte length", finding.byte_length != null ? String(finding.byte_length) : "—"],
      ["Confidence", finding.confidence.toFixed(2)],
      ["Source", finding.source],
      ["Line", String(finding.line)],
      ["Occurrences", String(finding.occurrences || 1)],
      ["Notes", finding.notes || "—"],
    ];

    const kv = rows
      .map(
        ([key, value]) =>
          `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>`
      )
      .join("");

    els.modalBody.innerHTML =
      `<dl class="kv">${kv}</dl>` +
      `<pre class="ctx">${escapeHtml(finding.context || "")}</pre>` +
      `<div class="modal-actions">` +
      `<button class="ghost" type="button" id="copyValue">Copy value</button>` +
      `<button class="ghost" type="button" id="copyContext">Copy context</button>` +
      `</div>`;

    $("copyValue").addEventListener("click", () => copy(finding.value));
    $("copyContext").addEventListener("click", () => copy(finding.context || ""));

    els.modal.hidden = false;
  }

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      setStatus("Copied to clipboard", "ok");
    } catch {
      setStatus("Clipboard unavailable", "bad");
    }
  }

  function closeModal() {
    els.modal.hidden = true;
    els.modalBody.innerHTML = "";
  }

  // ------------------------------------------------------------------
  // Export
  // ------------------------------------------------------------------

  function download(filename, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function safeName() {
    const project = (state.report?.project || "scan").replace(/[^\w.-]+/g, "_");
    return `js_analyzer_${project}`;
  }

  function exportJson() {
    if (!state.report) return;
    download(`${safeName()}.json`, JSON.stringify(state.report, null, 2), "application/json");
  }

  function exportMarkdown() {
    if (!state.report) return;
    download(`${safeName()}.md`, toMarkdown(state.report), "text/markdown");
  }

  function toMarkdown(report) {
    const stats = report.stats || {};
    const lines = [
      "# JS Analyzer — Crypto Recon Report",
      "",
      `**Project:** ${report.project}  `,
      `**Generated:** ${report.generated_at}  `,
      `**Sources scanned:** ${stats.sources ?? report.sources.length}  `,
      `**Findings:** ${stats.findings ?? report.findings.length}  `,
      `**High confidence:** ${stats.high_confidence ?? 0}  `,
      "",
      "> Static analysis only. The scanner never executes JavaScript. Use only on applications you are authorized to test.",
      "",
    ];

    if (stats.algorithms?.length) lines.push(`- **Algorithms:** ${stats.algorithms.join(", ")}`);
    if (stats.modes?.length) lines.push(`- **Modes:** ${stats.modes.join(", ")}`);
    if (stats.libraries?.length) lines.push(`- **Libraries:** ${stats.libraries.join(", ")}`);
    if (stats.envelopes?.length) lines.push(`- **Envelope fields:** ${stats.envelopes.join(", ")}`);
    lines.push("");

    const groups = new Map();
    for (const finding of report.findings) {
      if (!groups.has(finding.ftype)) groups.set(finding.ftype, []);
      groups.get(finding.ftype).push(finding);
    }

    const mdCell = (value) => String(value).replace(/\|/g, "\\|").replace(/\n/g, " ");

    for (const [type, items] of groups) {
      lines.push(`### ${TYPE_LABELS[type] || type} (${items.length})`, "");
      lines.push("| Confidence | Name | Value | Encoding | Bytes | Source | Line |");
      lines.push("|---:|---|---|---|---:|---|---:|");
      for (const f of items) {
        lines.push(
          `| ${f.confidence.toFixed(2)} | \`${mdCell(f.name)}\` | \`${mdCell(shorten(f.value, 140))}\` | ` +
          `${mdCell(f.encoding || "")} | ${f.byte_length ?? ""} | \`${mdCell(f.source)}\` | ${f.line} |`
        );
      }
      lines.push("");
    }

    if (report.errors?.length) {
      lines.push("## Errors / skipped sources", "");
      for (const error of report.errors) lines.push(`- ${error}`);
      lines.push("");
    }

    return lines.join("\n");
  }

  // ------------------------------------------------------------------
  // Events
  // ------------------------------------------------------------------

  els.scanBtn.addEventListener("click", runScan);

  els.clearBtn.addEventListener("click", () => {
    state.files = [];
    state.report = null;
    renderFileList();
    els.urls.value = "";
    els.project.value = "";
    els.resultsView.hidden = true;
    els.empty.hidden = false;
    setStatus("");
  });

  els.pickFiles.addEventListener("click", () => els.fileInput.click());
  els.pickDir.addEventListener("click", () => els.dirInput.click());
  els.fileInput.addEventListener("change", (event) => {
    addFiles(event.target.files);
    event.target.value = "";
  });
  els.dirInput.addEventListener("change", (event) => {
    addFiles(event.target.files);
    event.target.value = "";
  });

  ["dragenter", "dragover"].forEach((name) => {
    els.drop.addEventListener(name, (event) => {
      event.preventDefault();
      els.drop.classList.add("drag");
    });
  });
  ["dragleave", "drop"].forEach((name) => {
    els.drop.addEventListener(name, (event) => {
      event.preventDefault();
      els.drop.classList.remove("drag");
    });
  });
  els.drop.addEventListener("drop", (event) => addFiles(event.dataTransfer.files));

  els.search.addEventListener("input", () => {
    state.filterText = els.search.value.trim();
    renderFindings();
  });

  els.typeFilter.addEventListener("change", () => {
    state.filterType = els.typeFilter.value;
    renderFindings();
  });

  els.minConf.addEventListener("input", () => {
    state.minConf = Number(els.minConf.value);
    els.minConfOut.textContent = state.minConf.toFixed(2);
    renderFindings();
  });

  els.exportJson.addEventListener("click", exportJson);
  els.exportMd.addEventListener("click", exportMarkdown);

  els.modalClose.addEventListener("click", closeModal);
  els.modal.addEventListener("click", (event) => {
    if (event.target === els.modal) closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !els.modal.hidden) closeModal();
  });

  // Keyboard: Ctrl/Cmd+Enter to scan from the URL box.
  els.urls.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") runScan();
  });
})();
