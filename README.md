# JS Analyzer

Static crypto reconnaissance for JavaScript bundles. Point it at a URL, a JS file,
a folder, a source map, or a HAR capture, and it lists the algorithms, modes,
libraries, keys, IVs, salts, HMAC material, envelope fields, and endpoints it can
see in the source.

- 100% local — no cloud service, no telemetry, no database.
- Never executes JavaScript. It reads text and applies regexes plus heuristics.
- Works across projects. It is not tied to any one application or payload format.
- Python standard library only. No pip install, no virtualenv required.

Use it only on applications you own or are authorized to test.

---

## Quick start

Requirements: Python 3.10+ (tested on 3.14).

### Windows

Double-click `run.bat`, or from a terminal:

```bat
cd "E:\Tools\JS Analyzer"
python app.py
```

### Linux / macOS

```bash
cd "JS Analyzer"
python3 app.py
```

The browser opens at `http://127.0.0.1:8787/`. Disable auto-open with
`--no-browser` and change the port with `--port 9000`.

The server binds to `127.0.0.1` by default. Do not expose it publicly.

### Hosted web app (GitHub Pages)

The repo includes `.github/workflows/pages.yml`, which publishes the `static/`
folder with GitHub Actions. Push the repo to GitHub, then enable
**Settings → Pages → Build and deployment → Source: GitHub Actions** once; the
workflow deploys on every push to `main`.

There is no Python backend on GitHub Pages, so by default the hosted page
falls back to the browser-side scanner (`static/scanner.js`). File, folder,
HAR, and source-map scans run entirely in the visitor's browser — nothing is
uploaded. URL scans in that mode only work for targets that allow
cross-origin reads (CORS).

For reliable hosted URL scanning, deploy the Python backend once (the repo
includes a Render blueprint, `render.yaml`): create a Web Service / Blueprint
from this repo on Render, then put the service URL in `HOSTED_API_BASE` in
`static/app.js` (or share the hosted page with `?api=https://your-backend/`).
The hosted UI health-checks that backend first and uses it for `/api/scan`
when reachable; otherwise it stays in browser mode. The deployed service also
serves the web UI itself at `/`, so its URL can be shared directly as a
complete web application. The blueprint sets `JSANALYZER_PUBLIC_MODE=1` so
the hosted scanner refuses loopback/private-address fetches. Note that a
publicly deployed scanner still fetches arbitrary public URLs server-side, so
only expose it if that is acceptable for your use.

---

## Web UI

1. Optional: enter a project label, used in the report.
2. Add one or more URLs (one per line), or drop JS / HTML / HAR / MAP files.
   A folder picker is available for local source trees.
3. Adjust options if needed:
   - **Inline scripts** — scan `<script>` bodies in HTML.
   - **Source maps** — fetch `.map` files referenced by bundles.
   - **External scripts** — include third-party script URLs.
   - **Skip TLS verify** — for self-signed test environments only.
   - **Timeout / Max scripts** — network and crawl limits.
4. Press **Scan**.
5. Filter by type, free text, or minimum confidence. Click a finding for the
   full value, encoding, byte length, and surrounding source context.
6. Export **JSON** (machine-readable) or **Markdown** (shareable report).

Nothing leaves your machine. Uploaded files are held in memory for the scan.

---

## CLI

Scan a single file:

```bash
python -m jsanalyzer --file samples/sample-app.js --project demo
```

Scan a URL, a local folder, and write custom report paths:

```bash
python -m jsanalyzer \
  --url https://app.example.com \
  --dir ./dist \
  --project payments-web \
  --out reports/payments.json \
  --md reports/payments.md
```

Useful flags:

| Flag | Meaning |
|---|---|
| `--url` | Page, JS bundle, source map, or HAR URL (repeatable) |
| `--file` | Local file (repeatable) |
| `--dir` | Directory scanned recursively (repeatable) |
| `--project` | Label used in the report |
| `--insecure` | Skip TLS certificate verification |
| `--no-inline` | Skip inline HTML scripts |
| `--no-source-maps` | Do not fetch `.map` files |
| `--no-external` | Only fetch scripts from the page origin |
| `--max-scripts` | Script cap per HTML page (default 40) |
| `--timeout` | Per-request timeout in seconds (default 20) |
| `--fail-on-high` | Exit code 2 when any finding has confidence ≥ 0.75 |

From the project root you can also use `python -m jsanalyzer.cli ...`.

---

## What it looks for

| Category | Examples |
|---|---|
| Algorithms | AES, DES/3DES, RSA, ECC, ChaCha20, RC4, Blowfish, SM2/3/4, SHA-1/224/256/384/512, MD5, HMAC, KDFs |
| Modes | CBC, ECB, CTR, CFB, OFB, GCM, CCM, XTS |
| Libraries | CryptoJS, WebCrypto, Node crypto, JSEncrypt, forge, SJCL, NaCl/libsodium, OpenSSL |
| Key material | `aesKey`, `secret`, `passphrase`, `hmacSecret`, `privateKey`, `tokenSeed`, … |
| IV / nonce | `iv`, `nonce`, and similar identifiers |
| Salt | `salt`, `seed`, `entropy` |
| Encodings | UTF-8, hex, Base64, PEM, byte arrays (`new Uint8Array([...])`) |
| Envelope fields | `REQUEST_DATA`, `RESPONSE_DATA`, `REQUEST_TOKEN`, `encryptedPayload`, `cipherText`, `secureData` |
| Endpoints | Absolute URLs, API-looking paths, JWTs |

Values are classified, not trusted. A key name plus a 16/24/32-byte value raises
confidence; placeholder text such as `changeme`, `test`, or `00000000` lowers it.
Each finding carries:

- `ftype` — key, IV, salt, hmac_key, private_key, algorithm, mode, library, envelope, endpoint, jwt, token_seed
- `name` — the identifier or rule that matched
- `value` — the extracted value (byte arrays are rendered as hex)
- `encoding` — utf-8, hex, base64, pem, bytes
- `byte_length` — decoded length when it can be inferred
- `confidence` — 0.00–1.00 heuristic score
- `source`, `line`, `lines`, `occurrences`, `context`, `notes`

Duplicate values are merged per source, so a key used ten times appears once
with an occurrence count and all line numbers.

---

## Inputs

- HTML pages: inline and external scripts are extracted automatically.
- JavaScript / TypeScript source and bundles (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`).
- Source maps: `sourcesContent` entries are scanned as separate documents.
- HAR captures: request bodies and response bodies are scanned as documents.
- JSON and plain text files.

When a page references `.map` files and **Source maps** is enabled, the map is
fetched and its original sources are analyzed. This often surfaces readable
function names and key-handling code that a minified bundle hides.

---

## How it works

```
URL / files
   │
   ├── fetcher.py   fetch pages, scripts, maps, HAR; extract inline scripts
   ├── scanner.py   run rules, classify values, deduplicate
   ├── rules.py     algorithms, modes, libraries, key patterns, scoring
   ├── report.py    JSON + Markdown output
   └── server.py    local web UI and /api/scan
```

The scanner is deliberately conservative about network access:

- 15 MB cap per response, with truncation reported.
- 40 scripts per page by default.
- `data:`, `javascript:`, and fragment URLs are skipped.
- Errors are collected per source and never abort the whole scan.

No code from a scanned target is evaluated, imported, or written to disk.

---

## Project layout

```
JS Analyzer/
├── app.py                  # start the web UI / backend
├── run.bat                 # Windows launcher
├── render.yaml             # optional one-click backend deployment (Render)
├── jsanalyzer/
│   ├── cli.py              # command line
│   ├── fetcher.py          # URL, HTML, source map, HAR handling
│   ├── models.py           # Finding / SourceDocument / ScanReport
│   ├── report.py           # JSON and Markdown writers
│   ├── rules.py            # detection patterns and value scoring
│   ├── scanner.py          # scan + dedupe + stats
│   └── server.py           # local HTTP server
├── static/                 # web UI + browser scanner (HTML/CSS/JS, no CDN)
│   └── scanner.js          # browser-side scanner used on static hosting
├── .github/workflows/
│   └── pages.yml           # GitHub Pages deployment for static/
├── samples/sample-app.js   # demo bundle with placeholder crypto material
├── demo/
│   ├── vuln-app/           # deliberately vulnerable fixture with planted secrets
│   ├── ground-truth.json   # known secrets, decoys and expected coverage
│   └── verify.py           # scores scanner recall/precision against the fixture
└── tests/                  # unittest suite
```

---

## Tests

```bash
python -m unittest discover -s tests -v
node tests/browser-smoke.js   # browser-side scanner against the same fixture
```

The suite covers value classification, encoding and byte length, placeholder
scoring, algorithm/mode/library detection, byte arrays, deduplication, Markdown
output, HTML script extraction, source maps, and HAR parsing.

### Ground-truth verification

`demo/vuln-app` is a small, deliberately vulnerable page. Its JavaScript embeds
fake AES keys, an IV, an HMAC secret, a salt, a passphrase, a PEM private key,
byte-array key material and a JWT, next to a vendor bundle full of decoys
(Babel `key:"push"` descriptors, CSS class names, font names, documentation
URLs). `demo/ground-truth.json` lists the expected result.

```bash
python demo/verify.py            # scan the fixture as local files
python demo/verify.py --serve    # serve it over HTTP and exercise the fetcher
python demo/verify.py --url http://127.0.0.1:8899/
python demo/verify.py --report /tmp/demo-report.json
```

The script prints recall and precision, checks the expected algorithms, modes,
libraries, envelope fields, endpoints and key types, and exits non-zero if any
planted secret is missed or any decoy is reported. It uses the real scanner, so
it doubles as a regression test for precision changes.

---

## Limitations

- Static analysis only. Values assembled at runtime, fetched from a server, or
  built through heavy string obfuscation may be missed.
- Confidence is a heuristic, not proof. Review the context before trusting a value.
- Encrypted or compressed inline data is reported as found, not decrypted.
- Source maps and scripts behind authentication require a reachable, authorized
  endpoint. The tool does not log in or replay sessions.
- The Markdown report may contain secrets. Redact before sharing outside the team.
