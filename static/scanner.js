/* JS Analyzer — browser-side scanner.
 *
 * This mirrors the Python scanner in jsanalyzer/rules.py + scanner.py so the
 * hosted web app can scan dropped files entirely in the browser (for example
 * on GitHub Pages, where there is no Python backend). It only reads text; it
 * never executes JavaScript from a scanned target.
 */
(function () {
  "use strict";

  const KEY_TYPES = new Set(["key_material", "iv", "salt", "hmac_key", "private_key", "token_seed"]);

  // -------------------------------------------------------------------------
  // Simple indicator patterns
  // -------------------------------------------------------------------------

  const ALGORITHMS = [
    [/\bAES(?:[-_ ]?(?:128|192|256))?\b/gi, "AES"],
    [/\b3DES\b|\bTriple[-_ ]?DES\b|\bTripleDES\b|\bDESede\b|\bDES\b/gi, "DES/3DES"],
    [/\bRSA\b/gi, "RSA"],
    [/\bECDSA\b|\bECDH\b|\bECC\b|\bEd25519\b|\bX25519\b/gi, "ECC"],
    [/\bChaCha20\b|\bChaCha\b|\bPoly1305\b/gi, "ChaCha20"],
    [/\bRC4\b|\bARC4\b/gi, "RC4"],
    [/\bBlowfish\b/gi, "Blowfish"],
    [/\bSM4\b|\bSM2\b|\bSM3\b/gi, "SM"],
    [/\bPBKDF2\b|\bscrypt\b|\bbcrypt\b|\bArgon2\b/gi, "KDF"],
    [/\bHMAC\b|\bHKDF\b/gi, "HMAC"],
    [/\bSHA[-_ ]?1\b|\bSHA1\b/gi, "SHA-1"],
    [/\bSHA[-_ ]?224\b|\bSHA224\b/gi, "SHA-224"],
    [/\bSHA[-_ ]?256\b|\bSHA256\b/gi, "SHA-256"],
    [/\bSHA[-_ ]?384\b|\bSHA384\b/gi, "SHA-384"],
    [/\bSHA[-_ ]?512\b|\bSHA512\b/gi, "SHA-512"],
    [/\bMD5\b/gi, "MD5"],
  ];

  const MODES = [
    [/\bCBC\b/gi, "CBC"],
    [/\bECB\b/gi, "ECB"],
    [/\bCTR\b/gi, "CTR"],
    [/\bCFB\b/gi, "CFB"],
    [/\bOFB\b/gi, "OFB"],
    [/\bGCM\b/gi, "GCM"],
    [/\bCCM\b/gi, "CCM"],
    [/\bXTS\b/gi, "XTS"],
  ];

  const LIBRARIES = [
    [/\bCryptoJS\b|\bcrypto-js\b/gi, "CryptoJS"],
    [/crypto\.subtle|window\.crypto|globalThis\.crypto/gi, "WebCrypto"],
    [/require\(\s*['"]crypto['"]\s*\)|from\s+['"]crypto['"]|node:crypto/gi, "Node crypto"],
    [/\bJSEncrypt\b/gi, "JSEncrypt"],
    [/\bforge\b/gi, "forge"],
    [/\bsjcl\b/gi, "SJCL"],
    [/\bnacl\b|\btweetnacl\b|\blibsodium\b/gi, "NaCl/libsodium"],
    [/\bOpenSSL\b|\bEVP_BytesToKey\b|\bSalted__\b/gi, "OpenSSL"],
    [/\bPBKDF2\b|\bcreateCipheriv\b|\bcreateDecipheriv\b/gi, "Node crypto"],
  ];

  const ENVELOPE_FIELDS = [
    [/\bREQUEST_DATA\b/g, "REQUEST_DATA"],
    [/\bRESPONSE_DATA\b/g, "RESPONSE_DATA"],
    [/\bREQUEST_TOKEN\b/g, "REQUEST_TOKEN"],
    [/\bRESPONSE_TOKEN\b/g, "RESPONSE_TOKEN"],
    [/\bencrypted(?:Data|Payload|Body|Request|Response)\b/gi, "encrypted_*"],
    [/\bcipher[-_ ]?text\b|\bcipherText\b/gi, "ciphertext"],
    [/\bsecure(?:Data|Payload|Body)\b/gi, "secure_*"],
  ];

  const INSTANCE_PATTERNS = [
    // Semicolons terminate packed string tables in vendor bundles.
    { re: /https?:\/\/[^\s'"`<>;]{6,300}/gi, label: "URL", group: 0 },
    {
      re: /["'`](\/(?:api|rest|v\d+|service|auth|login|encrypt|decrypt)[A-Za-z0-9_\-./?=&%{}:]*)["'`]/gi,
      label: "API path",
      group: 1,
    },
    { re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}/gi, label: "JWT", group: 0 },
  ];

  const BLOCKED_URL_HOSTS = [
    "w3.org", "openxmlformats.org", "schemas.microsoft.com", "purl.org",
    "ns.adobe.com", "json-schema.org", "xml.org", "gstatic.com",
    "googleapis.com", "jsdelivr.net", "unpkg.com", "bootstrapcdn.com",
    "cloudflare.com", "fontawesome.com", "github.com", "githubusercontent.com",
    "github.io", "tools.ietf.org", "getbootstrap.com", "popper.js.org",
    "getdatepicker.com", "datatables.net", "pdfmake.org", "stuk.github.io",
    "stuartk.com", "eligrey.com", "developer.mozilla.org", "mdn.mozilla.org",
    "angular.io", "code.google.com", "plnkr.co", "hammerjs.github.io",
    "googletagmanager.com", "google-analytics.com", "googlesyndication.com",
    "doubleclick.net", "example.com", "example.org", "example.net",
    "yourdomain.com", "someurl.com", "site.org", "domain.com", "webkit.org",
  ];
  const ASSET_EXT_RE = /\.(?:js|mjs|css|map|woff2?|ttf|eot|otf|png|jpe?g|gif|svg|ico|webp|mp[34]|txt|md)(?:[?#]|$)/i;
  const API_SEGMENT_RE = /\/(?:api|rest|graphql|gql|v[1-9]\d*|auth|oauth2?|login|logout|token|refresh|encrypt|decrypt|sign|verify|keys?|secret|session|admin|internal|service|services|submit|upload|users?|accounts?|payments?|orders?)(?:[/?#]|$)/i;

  function isUsefulEndpoint(value, label, source) {
    if (label === "API path" || label === "JWT") return true;
    let parsed;
    try {
      parsed = new URL(String(value).trim());
    } catch {
      return false;
    }
    const host = (parsed.hostname || "").toLowerCase();
    if (!host) return false;
    if (/[%${}*]/.test(host) || /\s/.test(host)) return false;
    if (BLOCKED_URL_HOSTS.some((blocked) => host === blocked || host.endsWith("." + blocked))) return false;
    if (ASSET_EXT_RE.test(parsed.pathname)) return false;
    if (API_SEGMENT_RE.test(parsed.pathname)) return true;
    if (parsed.search && parsed.search.includes("=")) return true;
    let sourceHost = "";
    if (typeof source === "string" && /^https?:\/\//i.test(source)) {
      try {
        sourceHost = new URL(source).hostname.toLowerCase();
      } catch {
        sourceHost = "";
      }
    }
    return Boolean(sourceHost && host === sourceHost && parsed.pathname !== "" && parsed.pathname !== "/");
  }

  // -------------------------------------------------------------------------
  // Key-material patterns and value heuristics (mirror of rules.py)
  // -------------------------------------------------------------------------

  const KEY_WORD = "(?:key|iv|salt|secret|passphrase|passwd|hmac|nonce|cipher|seed|vector|entropy|token|pepper)";
  const KEY_NAME = "(?<![A-Za-z0-9_$])(?:" + KEY_WORD + "[A-Za-z0-9_$]*|[A-Za-z_$][\\w$]*" + KEY_WORD + "[A-Za-z0-9_$]*)";

  const ASSIGN_RE = new RegExp(
    "(?<name>" + KEY_NAME + ")\\s*[:=]\\s*(?<quote>['\"`])(?<value>(?:\\\\.|(?!\\k<quote>).){3,400})\\k<quote>",
    "gi"
  );
  const QUOTED_ASSIGN_RE = new RegExp(
    "(?<q1>['\"])(?<name>[A-Za-z0-9_$\\- ]{0,40}?" + KEY_WORD + "[A-Za-z0-9_$\\- ]{0,40}?)\\k<q1>" +
      "\\s*(?::|=)\\s*(?<q2>['\"])(?<value>(?:\\\\.|(?!\\k<q2>).){3,400})\\k<q2>",
    "gi"
  );
  const CRYPTO_PARSE_RE = new RegExp(
    "(?<name>" + KEY_NAME + ")\\s*[:=]\\s*CryptoJS\\.enc\\.(?<enc>Utf8|Hex|Base64|Latin1)\\.parse\\(\\s*(?<quote>['\"])(?<value>.*?)\\k<quote>\\s*\\)",
    "gi"
  );
  const BYTES_CALL_RE = /(?<fn>Buffer\.from|atob|btoa|Uint8Array\.from|new\s+Uint8Array)\(\s*(?<quote>['"])(?<value>.*?)\k<quote>(?<tail>[^)]{0,80})\)/gi;
  const AES_CALL_KEY_RE = /(?:CryptoJS\.AES\.(?:encrypt|decrypt)|AES\.(?:encrypt|decrypt))\((?<pre>[\s\S]{0,300}?),\s*(?<quote>['"])(?<value>.*?)\k<quote>/gi;
  const UINT8_ARRAY_RE = new RegExp(
    "(?<name>" + KEY_NAME + ")\\s*[:=]\\s*(?:new\\s+Uint8Array|Uint8Array\\.from)\\s*\\(\\s*\\[(?<value>[0-9,\\s]{3,400})\\]\\s*\\)",
    "gi"
  );
  const ASSIGN_BEFORE_RE = new RegExp("(?<name>" + KEY_NAME + ")\\s*[:=]\\s*$", "gi");

  const CRYPTO_CONTEXT_RE = /\b(?:AES|DES|RSA|HMAC|CryptoJS|encrypt|decrypt|cipher|key|iv|salt|secret|passphrase|nonce|pbkdf2|openssl|webcrypto|crypto\.subtle)\b/i;
  const STRONG_CRYPTO_CONTEXT_RE = /\b(?:AES|DES|3DES|RSA|ECDSA|ECDH|HMAC|HmacSHA\d*|CryptoJS|encrypt|decrypt|cipher|createCipher|createDecipher|crypto\.subtle|pbkdf2|scrypt|argon2|bcrypt|Salted__|OpenSSL|JSEncrypt|forge|sjcl|nacl)\b/i;
  const TELEMETRY_CONTEXT_RE = /\b(?:metrics?|analytics|telemetry|sendBeacon|beacon|track(?:ing)?|gtag|tag manager|pixel|merchant)\b/i;

  const GENERIC_KEY_NAMES = new Set(["key", "data_key", "data_api_key", "public_key_id"]);
  const WEAK_VALUES = new Set([
    "changeme", "change_me", "password", "passw0rd", "secret", "test", "testing",
    "admin", "123456", "12345678", "1234567890", "yourkey", "your_key", "key",
    "iv", "salt", "undefined", "null", "none", "default", "sample", "example",
    "xxxxxxxx", "00000000", "aaaaaaaa",
  ]);
  const PLACEHOLDERS = new Set([
    "changeme", "change_me", "password", "passw0rd", "test", "testing",
    "admin", "yourkey", "your_key", "key", "iv", "salt", "undefined",
    "null", "none", "default", "sample", "example", "xxxxxxxx", "00000000",
    "aaaaaaaa",
  ]);
  const KEYWORD_TOKENS = new Set([
    "key", "iv", "salt", "secret", "passphrase", "passwd", "hmac", "nonce",
    "cipher", "seed", "vector", "entropy", "token", "pepper", "private",
    "sign", "signature", "public",
  ]);
  const STRONG_SECRET_NAME_TOKENS = new Set(["passphrase", "password", "passwd", "secret", "pepper", "private"]);
  const COMPOUND_HINTS = [
    ["privatekey", "private_key"], ["hmacsecret", "hmac_key"], ["hmackey", "hmac_key"],
    ["signingkey", "hmac_key"], ["saltvalue", "salt"], ["ivvalue", "iv"],
    ["noncevalue", "iv"], ["initializationvector", "iv"], ["apikey", "key_material"],
    ["aeskey", "key_material"], ["deskey", "key_material"], ["rsakey", "key_material"],
    ["secretkey", "key_material"], ["clientsecret", "key_material"], ["encryptionkey", "key_material"],
    ["sessionkey", "key_material"], ["masterkey", "key_material"], ["clientkey", "key_material"],
    ["serverkey", "key_material"], ["appkey", "key_material"], ["authkey", "key_material"],
    ["accesskey", "key_material"], ["refreshkey", "key_material"], ["publickey", "key_material"],
  ];

  const PLAIN_WORD_RE = /^_*[A-Za-z][A-Za-z0-9_-]*$/;
  const URLISH_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/\/|\.{0,2}\/|[A-Za-z]:[\\/])/i;
  const CODE_PUNCT_RE = /[{}<>;\[\](),]/;
  const DOTTED_PATH_RE = /^[A-Za-z_$][\w$-]*(?:\.[\w$-]+)+$/;

  function nameTokens(name) {
    const spaced = String(name).replace(/(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/g, " ");
    return new Set(spaced.split(/[^A-Za-z0-9]+/).filter(Boolean).map((part) => part.toLowerCase()));
  }

  function inferFtype(name) {
    const tokens = nameTokens(name);
    const hasAny = (values) => values.some((value) => tokens.has(value));
    if (tokens.has("private") && tokens.has("key")) return ["private_key", true];
    if (tokens.has("initialization") && tokens.has("vector")) return ["iv", true];
    if (hasAny(["iv", "nonce"])) return ["iv", true];
    if (tokens.has("salt")) return ["salt", true];
    if (hasAny(["hmac", "sign", "signature"])) return ["hmac_key", true];
    if (hasAny(["key", "secret", "passphrase", "passwd", "pepper"])) return ["key_material", true];
    if (hasAny(["token", "seed"])) return ["token_seed", true];
    const flat = String(name).toLowerCase().replace(/[^a-z0-9]/g, "");
    for (const [suffix, ftype] of COMPOUND_HINTS) {
      if (flat.endsWith(suffix) && flat.length > suffix.length) return [ftype, true];
    }
    return ["key_material", hasAny([...KEYWORD_TOKENS])];
  }

  function isPublicSiteKeyName(name) {
    const tokens = nameTokens(name);
    const flat = String(name).toLowerCase().replace(/[^a-z0-9]/g, "");
    if ((tokens.has("site") || tokens.has("publishable")) && tokens.has("key")) return true;
    return flat.endsWith("sitekey") || flat.endsWith("publishablekey") || (tokens.has("recaptcha") && tokens.has("key"));
  }

  function isIdentifierLike(value) {
    const v = String(value).trim();
    if (!PLAIN_WORD_RE.test(v)) return false;
    return v.startsWith("_") || !/[0-9]/.test(v);
  }

  function tryHexByteLength(value) {
    const clean = String(value).replace(/[\s:_-]/g, "");
    if (clean.length >= 8 && clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean)) return clean.length / 2;
    return null;
  }

  function tryBase64ByteLength(value) {
    const clean = String(value).replace(/\s+/g, "");
    if (clean.length < 8) return null;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
    if (clean.length % 4 === 1) return null;
    const padded = clean + "=".repeat((-clean.length) % 4);
    try {
      return atob(padded).length;
    } catch {
      return null;
    }
  }

  const textEncoder = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;
  function utf8ByteLength(value) {
    if (textEncoder) return textEncoder.encode(String(value)).length;
    return unescape(encodeURIComponent(String(value))).length;
  }

  function shannonEntropy(value) {
    if (!value) return 0;
    const counts = new Map();
    for (const ch of String(value)) counts.set(ch, (counts.get(ch) || 0) + 1);
    const length = String(value).length;
    let entropy = 0;
    for (const count of counts.values()) {
      const p = count / length;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function unescapeJsString(value) {
    const map = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", "\\": "\\", "'": "'", '"': '"', "`": "`" };
    return String(value).replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (_match, token) => {
      if (token.startsWith("x") || token.startsWith("u")) return String.fromCharCode(parseInt(token.slice(1), 16));
      return Object.prototype.hasOwnProperty.call(map, token) ? map[token] : token;
    });
  }

  function isPlausibleSecret(name, value, context = "") {
    const v = String(value).trim();
    if (!v) return [false, "empty"];
    if (/BEGIN [A-Z ]*PRIVATE KEY/.test(v)) return [true, "pem private key"];
    if (v.length < 4) return [false, "too short"];
    if (v.includes("${")) return [false, "template expression, not a literal"];
    if (URLISH_RE.test(v)) return [false, "URL or filesystem path"];
    if (/\s/.test(v)) return [false, "free text"];
    if (PLACEHOLDERS.has(v.toLowerCase())) return [true, "placeholder"];
    if (CODE_PUNCT_RE.test(v)) return [false, "code fragment"];
    if (/^#(?:[0-9a-fA-F]{3,8})$/.test(v)) return [false, "CSS color"];

    const strongContext = STRONG_CRYPTO_CONTEXT_RE.test(context);
    const weakContext = CRYPTO_CONTEXT_RE.test(context);
    if (!strongContext && (v.startsWith(".") || DOTTED_PATH_RE.test(v))) return [false, "dotted identifier/namespace"];
    if (!strongContext && GENERIC_KEY_NAMES.has(String(name).trim().toLowerCase())) {
      if (!weakContext || TELEMETRY_CONTEXT_RE.test(context)) return [false, "generic key name without crypto context"];
    }
    if (isIdentifierLike(v)) {
      const tokens = nameTokens(name);
      if ([...STRONG_SECRET_NAME_TOKENS].some((token) => tokens.has(token)) && v.length >= 12) return [true, ""];
      if (!strongContext) return [false, "identifier/class name, not key material"];
    }

    const alnum = [...v].filter((ch) => /[A-Za-z0-9]/.test(ch)).length;
    if (alnum < Math.max(4, Math.floor(v.length * 0.5))) return [false, "punctuation-heavy"];
    if (tryHexByteLength(v) === null && tryBase64ByteLength(v) === null && v.length < 8) {
      return [false, "too short to be key material"];
    }
    return [true, ""];
  }

  function analyseValue(name, rawValue, encodingHint = null, context = "") {
    const value = unescapeJsString(String(rawValue).trim());
    const hint = String(encodingHint || "").toLowerCase();
    let encoding = "utf-8";
    let byteLength = null;

    if (/BEGIN [A-Z ]*PRIVATE KEY/.test(value)) {
      encoding = "pem";
      byteLength = utf8ByteLength(value);
    } else if (hint === "hex") {
      encoding = "hex";
      byteLength = tryHexByteLength(value);
    } else if (hint === "base64") {
      encoding = "base64";
      byteLength = tryBase64ByteLength(value);
    } else if (hint === "utf8" || hint === "latin1") {
      encoding = "utf-8";
      byteLength = utf8ByteLength(value);
    } else {
      const hexBytes = tryHexByteLength(value);
      if (hexBytes !== null && value.length >= 16) {
        byteLength = hexBytes;
        encoding = "hex";
      } else {
        const b64Bytes = tryBase64ByteLength(value);
        if (b64Bytes !== null && (/[+\/=]/.test(value) || (value.length % 4 === 0 && value.length >= 24))) {
          byteLength = b64Bytes;
          encoding = "base64";
        } else {
          byteLength = utf8ByteLength(value);
          encoding = "utf-8";
        }
      }
    }

    const pemPrivate = /BEGIN [A-Z ]*PRIVATE KEY/.test(value);
    let [ftype, keywordHit] = inferFtype(name);
    if (pemPrivate) ftype = "private_key";

    const [plausible, plausibilityReason] = isPlausibleSecret(name, value, context);
    const tokens = nameTokens(name);
    const genericName = GENERIC_KEY_NAMES.has(String(name).trim().toLowerCase()) ||
      (tokens.size === 1 && tokens.has("key"));
    const strongContext = STRONG_CRYPTO_CONTEXT_RE.test(context);

    let confidence = 0.55;
    const notes = [];
    if (keywordHit) confidence += 0.18;
    else notes.push("weak identifier match");
    if (strongContext) confidence += 0.1;
    else if (CRYPTO_CONTEXT_RE.test(context) && !genericName) confidence += 0.05;

    if (byteLength === 16 || byteLength === 24 || byteLength === 32) {
      confidence += 0.05;
      if (ftype === "key_material") notes.push(`symmetric key length (${byteLength} bytes)`);
    } else if (ftype === "iv" && [8, 12, 16].includes(byteLength)) {
      confidence += 0.05;
    } else if (ftype === "salt" && [8, 16, 32].includes(byteLength)) {
      confidence += 0.05;
    }

    if (WEAK_VALUES.has(value.toLowerCase().trim()) || value.length < 4) {
      confidence -= 0.35;
      notes.push("weak/placeholder-looking value");
    }
    if (shannonEntropy(value) >= 3.5 && value.length >= 16) confidence += 0.05;
    if (genericName && ftype === "key_material") {
      confidence = Math.min(confidence, 0.62);
      notes.push("generic key name; confirm cryptographic use");
    }
    if (ftype === "key_material" && isPublicSiteKeyName(name)) {
      confidence = Math.min(confidence, 0.32);
      notes.push("public site key; not secret key material");
    }
    if (!strongContext && TELEMETRY_CONTEXT_RE.test(context)) {
      confidence = Math.min(confidence, 0.42);
      notes.push("telemetry/analytics context, not encryption");
    }
    if (!plausible) {
      confidence = 0.15;
      notes.push("not key material: " + plausibilityReason);
    }

    return {
      ftype,
      value,
      encoding,
      byte_length: byteLength,
      confidence: Math.max(0.1, Math.min(0.98, confidence)),
      plausible,
      keyword_hit: keywordHit,
      reason: plausibilityReason,
      notes: notes.join("; "),
    };
  }

  function* iterQuotedStrings(text, minLen = 16, maxLen = 128) {
    const length = text.length;
    let index = 0;
    while (index < length) {
      const quote = text[index];
      if (quote !== "'" && quote !== '"' && quote !== "`") {
        index += 1;
        continue;
      }
      let cursor = index + 1;
      const limit = Math.min(length, index + 1 + maxLen * 2);
      let closed = false;
      while (cursor < limit) {
        const ch = text[cursor];
        if (ch === "\\") {
          cursor += 2;
          continue;
        }
        if (ch === quote) {
          const value = text.slice(index + 1, cursor);
          if (value.length >= minLen && value.length <= maxLen) yield { start: index, end: cursor + 1, value };
          index = cursor + 1;
          closed = true;
          break;
        }
        if (ch === "\n" && quote !== "`") {
          index += 1;
          closed = true;
          break;
        }
        cursor += 1;
      }
      if (!closed) index += 1;
    }
  }

  // -------------------------------------------------------------------------
  // Scanning
  // -------------------------------------------------------------------------

  function lineStartsFor(text) {
    const starts = [0];
    for (let i = 0; i < text.length; i++) if (text[i] === "\n") starts.push(i + 1);
    return starts;
  }

  function lineNumberAt(starts, offset) {
    let lo = 0;
    let hi = starts.length - 1;
    let ans = 0;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (starts[mid] <= offset) {
        ans = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return ans + 1;
  }

  function contextFor(text, starts, start, end, radius = 150) {
    const lineStart = starts[lineNumberAt(starts, start) - 1];
    let lineEnd = text.indexOf("\n", end);
    if (lineEnd === -1) lineEnd = text.length;
    const line = text.slice(lineStart, lineEnd);
    let snippet;
    if (line.length <= 500) {
      snippet = line;
    } else {
      snippet = "…" + text.slice(Math.max(lineStart, start - radius), Math.min(lineEnd, end + radius)).trim() + "…";
    }
    return snippet.trim().slice(0, 600);
  }

  function makeFinding({ ftype, name, value, source, text, starts, start, end, confidence, notes = "", encoding = "", byteLength = null }) {
    return {
      ftype,
      name,
      value,
      source,
      line: lineNumberAt(starts, start),
      context: contextFor(text, starts, start, end),
      confidence: Math.round(confidence * 100) / 100,
      category: "crypto",
      encoding,
      byte_length: byteLength,
      notes,
      occurrences: 1,
      lines: [],
    };
  }

  function freshGlobal(re) {
    const flags = re.flags.includes("g") ? re.flags : re.flags + "g";
    return new RegExp(re.source, flags);
  }

  function scanSimplePatterns(text, source, starts, patterns, ftype, baseConfidence, useLabelAsValue) {
    const out = [];
    for (const [pattern, label] of patterns) {
      for (const match of text.matchAll(freshGlobal(pattern))) {
        const matched = match[0];
        if (!matched) continue;
        const value = useLabelAsValue ? label : matched.trim();
        out.push(makeFinding({
          ftype,
          name: label,
          value,
          source,
          text,
          starts,
          start: match.index,
          end: match.index + matched.length,
          confidence: baseConfidence,
          notes: label !== matched ? label : "",
        }));
      }
    }
    return out;
  }

  function addKeyFinding(out, { text, starts, source, start, end, name, rawValue, encodingHint = null, confidenceFloor = 0, requireKeyword = false }) {
    if (!rawValue || rawValue.length > 500) return;
    let context = contextFor(text, starts, start, end);
    if (name) context = context.split(name).join(" ");
    const info = analyseValue(name, rawValue, encodingHint, context);
    if (!info.plausible) return;
    if (requireKeyword && !info.keyword_hit) return;
    if (info.confidence < 0.25 && !info.keyword_hit) return;
    out.push(makeFinding({
      ftype: info.ftype,
      name,
      value: info.value,
      source,
      text,
      starts,
      start,
      end,
      confidence: Math.max(confidenceFloor, info.confidence),
      notes: info.notes,
      encoding: info.encoding,
      byteLength: info.byte_length,
    }));
  }

  function inferName(text, start) {
    const windowText = text.slice(Math.max(0, start - 160), start);
    let found = "bytes_call";
    for (const match of windowText.matchAll(freshGlobal(ASSIGN_BEFORE_RE))) found = match.groups.name;
    return found;
  }

  function scanText(text, source) {
    const starts = lineStartsFor(text);
    const out = [];
    out.push(...scanSimplePatterns(text, source, starts, ALGORITHMS, "algorithm", 0.74, true));
    out.push(...scanSimplePatterns(text, source, starts, MODES, "mode", 0.64, true));
    out.push(...scanSimplePatterns(text, source, starts, LIBRARIES, "library", 0.84, true));
    out.push(...scanSimplePatterns(text, source, starts, ENVELOPE_FIELDS, "envelope", 0.78, false));

    for (const spec of INSTANCE_PATTERNS) {
      for (const match of text.matchAll(freshGlobal(spec.re))) {
        let value = spec.group ? match[spec.group] : match[0];
        if (!value) continue;
        value = value.replace(/[.,;)\]}]+$/, "");
        if (!value) continue;
        if (spec.label === "URL" && !isUsefulEndpoint(value, spec.label, source)) continue;
        const ftype = spec.label === "JWT" ? "jwt" : "endpoint";
        out.push(makeFinding({
          ftype,
          name: spec.label,
          value: value.trim(),
          source,
          text,
          starts,
          start: match.index,
          end: match.index + match[0].length,
          confidence: spec.label === "JWT" ? 0.88 : 0.52,
        }));
      }
    }

    for (const match of text.matchAll(freshGlobal(ASSIGN_RE))) {
      addKeyFinding(out, {
        text, starts, source,
        start: match.index, end: match.index + match[0].length,
        name: match.groups.name, rawValue: match.groups.value, requireKeyword: true,
      });
    }

    for (const match of text.matchAll(freshGlobal(QUOTED_ASSIGN_RE))) {
      addKeyFinding(out, {
        text, starts, source,
        start: match.index, end: match.index + match[0].length,
        name: match.groups.name.trim(), rawValue: match.groups.value, requireKeyword: true,
      });
    }

    const encMap = { utf8: "utf8", hex: "hex", base64: "base64", latin1: "latin1" };
    for (const match of text.matchAll(freshGlobal(CRYPTO_PARSE_RE))) {
      addKeyFinding(out, {
        text, starts, source,
        start: match.index, end: match.index + match[0].length,
        name: match.groups.name, rawValue: match.groups.value,
        encodingHint: encMap[String(match.groups.enc).toLowerCase()] || null,
      });
    }

    for (const match of text.matchAll(freshGlobal(BYTES_CALL_RE))) {
      const fn = match.groups.fn.toLowerCase().replace(/ /g, "");
      const tail = String(match.groups.tail || "").toLowerCase();
      let hint = "utf8";
      if (fn === "atob" || tail.includes("base64")) hint = "base64";
      else if (tail.includes("hex")) hint = "hex";
      addKeyFinding(out, {
        text, starts, source,
        start: match.index, end: match.index + match[0].length,
        name: inferName(text, match.index), rawValue: match.groups.value,
        encodingHint: hint, confidenceFloor: 0.58,
      });
    }

    for (const match of text.matchAll(freshGlobal(AES_CALL_KEY_RE))) {
      addKeyFinding(out, {
        text, starts, source,
        start: match.index, end: match.index + match[0].length,
        name: "aes_call_key", rawValue: match.groups.value, confidenceFloor: 0.62,
      });
    }

    for (const match of text.matchAll(freshGlobal(UINT8_ARRAY_RE))) {
      let values;
      try {
        values = match.groups.value.replace(/\n/g, " ").split(",").map((part) => part.trim()).filter(Boolean).map((part) => Number(part));
      } catch {
        continue;
      }
      if (!values.length || values.some((value) => !Number.isInteger(value) || value < 0 || value > 255)) continue;
      const context = contextFor(text, starts, match.index, match.index + match[0].length);
      const rawString = String.fromCharCode(...values);
      const info = analyseValue(match.groups.name, rawString, "utf8", context);
      out.push(makeFinding({
        ftype: info.ftype,
        name: match.groups.name,
        value: values.map((value) => value.toString(16).padStart(2, "0")).join(" "),
        source,
        text,
        starts,
        start: match.index,
        end: match.index + match[0].length,
        confidence: Math.max(0.65, info.confidence),
        notes: "byte array; " + info.notes,
        encoding: "bytes",
        byteLength: values.length,
      }));
    }

    const seenValues = new Set(out.filter((finding) => KEY_TYPES.has(finding.ftype)).map((finding) => finding.value));
    let entropyAdded = 0;
    for (const span of iterQuotedStrings(text)) {
      if (entropyAdded >= 60) break;
      const value = span.value;
      if (seenValues.has(value) || value.length > 128) continue;
      if (!/^[A-Za-z0-9+/=_-]{16,128}$/.test(value)) continue;
      if (/^(?:https?:\/\/|\/\/|\/|\.{1,2}\/|[A-Za-z]:[\\/])/.test(value)) continue;
      if (/\s/.test(value)) continue;
      if (isIdentifierLike(value)) continue;
      if (/^[A-Za-z0-9]+$/.test(value) && value.length < 24) continue;
      const proximity = text.slice(Math.max(0, span.start - 200), Math.min(text.length, span.end + 200));
      if (!CRYPTO_CONTEXT_RE.test(proximity)) continue;
      if (TELEMETRY_CONTEXT_RE.test(proximity) && !STRONG_CRYPTO_CONTEXT_RE.test(proximity)) continue;
      if (shannonEntropy(value) < 3.5) continue;
      const [plausible] = isPlausibleSecret("candidate", value, proximity);
      if (!plausible) continue;
      const info = analyseValue("candidate", value, null, proximity);
      if (![16, 24, 32, 48, 64].includes(info.byte_length)) continue;
      out.push(makeFinding({
        ftype: info.ftype,
        name: "high_entropy_literal",
        value: info.value,
        source,
        text,
        starts,
        start: span.start,
        end: span.end,
        confidence: Math.min(0.6, info.confidence),
        notes: "high-entropy literal near crypto context",
        encoding: info.encoding,
        byteLength: info.byte_length,
      }));
      entropyAdded += 1;
      seenValues.add(value);
    }

    return out;
  }

  function isSourceMapSource(source) {
    const lowered = String(source).toLowerCase();
    return lowered.includes(".map ::") || lowered.endsWith(".map");
  }

  function dedupe(findings) {
    const groups = new Map();
    for (const finding of findings) {
      const key = JSON.stringify([finding.ftype, String(finding.name).toLowerCase(), finding.value]);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(finding);
    }

    const selected = [];
    for (const group of groups.values()) {
      const nonMap = group.filter((finding) => !isSourceMapSource(finding.source));
      if (nonMap.length) {
        selected.push(...nonMap);
        continue;
      }
      const best = group.reduce((candidate, finding) => (finding.confidence > candidate.confidence ? finding : candidate), group[0]);
      best.occurrences = group.reduce((sum, finding) => sum + (finding.occurrences || 1), 0);
      selected.push(best);
    }

    const merged = new Map();
    for (const finding of selected) {
      const key = JSON.stringify([finding.ftype, String(finding.name).toLowerCase(), finding.value, finding.source]);
      const existing = merged.get(key);
      if (!existing) {
        finding.lines = [finding.line];
        merged.set(key, finding);
        continue;
      }
      existing.occurrences += finding.occurrences || 1;
      if (!existing.lines.includes(finding.line) && existing.lines.length < 100) existing.lines.push(finding.line);
      if (finding.confidence > existing.confidence) existing.confidence = finding.confidence;
      if (finding.notes && !existing.notes.includes(finding.notes)) {
        existing.notes = `${existing.notes}; ${finding.notes}`.replace(/^;\s*/, "").replace(/;\s*$/, "");
      }
    }

    const typeOrder = {
      private_key: 0, key_material: 1, hmac_key: 2, salt: 3,
      iv: 4, token_seed: 5, jwt: 6, envelope: 7, endpoint: 8,
      algorithm: 9, mode: 10, library: 11,
    };
    const priorityTier = (finding) => {
      if (finding.ftype === "private_key") return 0;
      if (KEY_TYPES.has(finding.ftype)) return finding.confidence >= 0.6 ? 1 : 5;
      if (finding.ftype === "jwt") return 2;
      if (finding.ftype === "envelope") return 3;
      if (finding.ftype === "endpoint") return 4;
      if (finding.ftype === "algorithm") return 6;
      if (finding.ftype === "mode") return 7;
      if (finding.ftype === "library") return 8;
      return 9;
    };
    const compareText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

    return [...merged.values()].sort((a, b) =>
      priorityTier(a) - priorityTier(b) ||
      b.confidence - a.confidence ||
      (typeOrder[a.ftype] ?? 99) - (typeOrder[b.ftype] ?? 99) ||
      compareText(a.source, b.source) ||
      a.line - b.line
    );
  }

  function buildStats(findings, sources, errors) {
    const counts = {};
    for (const finding of findings) counts[finding.ftype] = (counts[finding.ftype] || 0) + 1;
    const sortedCounts = Object.fromEntries(Object.entries(counts).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
    const unique = (type) => [...new Set(findings.filter((finding) => finding.ftype === type).map((finding) => finding.value))].sort();
    return {
      findings: findings.length,
      sources: sources.length,
      errors: errors.length,
      high_confidence: findings.filter((finding) => finding.confidence >= 0.75).length,
      counts: sortedCounts,
      algorithms: unique("algorithm"),
      modes: unique("mode"),
      libraries: unique("library"),
      key_material: findings.filter((finding) => KEY_TYPES.has(finding.ftype)).length,
      endpoints: new Set(findings.filter((finding) => finding.ftype === "endpoint").map((finding) => finding.value)).size,
      envelopes: unique("envelope"),
    };
  }

  function scanDocuments(documents, options = {}) {
    const project = options.project || "scan";
    const errors = [...(options.errors || [])];
    const sources = [];
    const allFindings = [];
    for (const doc of documents || []) {
      sources.push(doc.source);
      try {
        allFindings.push(...scanText(String(doc.text || ""), doc.source));
      } catch (error) {
        errors.push(`${doc.source}: ${error && error.message ? error.message : error}`);
      }
    }
    const findings = dedupe(allFindings);
    return {
      project,
      generated_at: new Date().toISOString(),
      findings,
      sources,
      errors,
      stats: buildStats(findings, sources, errors),
    };
  }

  const api = {
    KEY_TYPES,
    scanText,
    scanDocuments,
    dedupe,
    analyseValue,
    isPlausibleSecret,
    inferFtype,
    nameTokens,
    isPublicSiteKeyName,
    isUsefulEndpoint,
    iterQuotedStrings,
  };

  if (typeof globalThis !== "undefined") globalThis.JSAnalyzerScanner = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})();
