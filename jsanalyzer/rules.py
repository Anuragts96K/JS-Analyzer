"""Regex rules and value heuristics for static JavaScript crypto recon."""
from __future__ import annotations

import base64
import binascii
import math
import re
import urllib.parse

# ---------------------------------------------------------------------------
# High-signal language / library / algorithm indicators
# ---------------------------------------------------------------------------

ALGORITHMS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bAES(?:[-_ ]?(?:128|192|256))?\b", re.I), "AES"),
    (re.compile(r"\b3DES\b|\bTriple[-_ ]?DES\b|\bTripleDES\b|\bDESede\b|\bDES\b", re.I), "DES/3DES"),
    (re.compile(r"\bRSA\b", re.I), "RSA"),
    (re.compile(r"\bECDSA\b|\bECDH\b|\bECC\b|\bEd25519\b|\bX25519\b", re.I), "ECC"),
    (re.compile(r"\bChaCha20\b|\bChaCha\b|\bPoly1305\b", re.I), "ChaCha20"),
    (re.compile(r"\bRC4\b|\bARC4\b", re.I), "RC4"),
    (re.compile(r"\bBlowfish\b", re.I), "Blowfish"),
    (re.compile(r"\bSM4\b|\bSM2\b|\bSM3\b", re.I), "SM"),
    (re.compile(r"\bPBKDF2\b|\bscrypt\b|\bbcrypt\b|\bArgon2\b", re.I), "KDF"),
    (re.compile(r"\bHMAC\b|\bHKDF\b", re.I), "HMAC"),
    (re.compile(r"\bSHA[-_ ]?1\b|\bSHA1\b", re.I), "SHA-1"),
    (re.compile(r"\bSHA[-_ ]?224\b|\bSHA224\b", re.I), "SHA-224"),
    (re.compile(r"\bSHA[-_ ]?256\b|\bSHA256\b", re.I), "SHA-256"),
    (re.compile(r"\bSHA[-_ ]?384\b|\bSHA384\b", re.I), "SHA-384"),
    (re.compile(r"\bSHA[-_ ]?512\b|\bSHA512\b", re.I), "SHA-512"),
    (re.compile(r"\bMD5\b", re.I), "MD5"),
]

MODES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bCBC\b", re.I), "CBC"),
    (re.compile(r"\bECB\b", re.I), "ECB"),
    (re.compile(r"\bCTR\b", re.I), "CTR"),
    (re.compile(r"\bCFB\b", re.I), "CFB"),
    (re.compile(r"\bOFB\b", re.I), "OFB"),
    (re.compile(r"\bGCM\b", re.I), "GCM"),
    (re.compile(r"\bCCM\b", re.I), "CCM"),
    (re.compile(r"\bXTS\b", re.I), "XTS"),
]

LIBRARIES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bCryptoJS\b|\bcrypto-js\b", re.I), "CryptoJS"),
    (re.compile(r"crypto\.subtle|window\.crypto|globalThis\.crypto", re.I), "WebCrypto"),
    (re.compile(r"require\(\s*['\"]crypto['\"]\s*\)|from\s+['\"]crypto['\"]|node:crypto", re.I), "Node crypto"),
    (re.compile(r"\bJSEncrypt\b", re.I), "JSEncrypt"),
    (re.compile(r"\bforge\b", re.I), "forge"),
    (re.compile(r"\bsjcl\b", re.I), "SJCL"),
    (re.compile(r"\bnacl\b|\btweetnacl\b|\blibsodium\b", re.I), "NaCl/libsodium"),
    (re.compile(r"\bOpenSSL\b|\bEVP_BytesToKey\b|\bSalted__\b", re.I), "OpenSSL"),
    (re.compile(r"\bPBKDF2\b|\bcreateCipheriv\b|\bcreateDecipheriv\b", re.I), "Node crypto"),
]

ENVELOPE_FIELDS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bREQUEST_DATA\b"), "REQUEST_DATA"),
    (re.compile(r"\bRESPONSE_DATA\b"), "RESPONSE_DATA"),
    (re.compile(r"\bREQUEST_TOKEN\b"), "REQUEST_TOKEN"),
    (re.compile(r"\bRESPONSE_TOKEN\b"), "RESPONSE_TOKEN"),
    (re.compile(r"\bencrypted(?:Data|Payload|Body|Request|Response)\b", re.I), "encrypted_*"),
    (re.compile(r"\bcipher[-_ ]?text\b|\bcipherText\b", re.I), "ciphertext"),
    (re.compile(r"\bsecure(?:Data|Payload|Body)\b", re.I), "secure_*"),
]

INSTANCE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Semicolons terminate packed string tables in vendor bundles
    # (for example CKEditor: "...;https://host/v1/convert;tokenUrl;...").
    (re.compile(r"https?://[^\s'\"`<>;]{6,300}", re.I), "URL"),
    (re.compile(r"[\"'`](/(?:api|rest|v\d+|service|auth|login|encrypt|decrypt)[A-Za-z0-9_\-./?=&%{}:]*)[\"'`]", re.I), "API path"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}", re.I), "JWT"),
]

# Documentation, XML namespaces, font/CDN hosts and static assets are not
# interesting endpoints in a JavaScript bundle.
_BLOCKED_URL_HOSTS = (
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
)
_ASSET_EXT_RE = re.compile(
    r"\.(?:js|mjs|css|map|woff2?|ttf|eot|otf|png|jpe?g|gif|svg|ico|webp|mp[34]|txt|md)(?:[?#]|$)",
    re.I,
)
_API_SEGMENT_RE = re.compile(
    r"/(?:api|rest|graphql|gql|v[1-9]\d*|auth|oauth2?|login|logout|token|refresh|"
    r"encrypt|decrypt|sign|verify|keys?|secret|session|admin|internal|service|"
    r"services|submit|upload|users?|accounts?|payments?|orders?)(?:[/?#]|$)",
    re.I,
)


def is_useful_endpoint(value: str, label: str, source: str = "") -> bool:
    """Keep API-looking URLs; drop namespaces, fonts, docs and asset files."""
    if label in {"API path", "JWT"}:
        return True
    parsed = urllib.parse.urlparse(value.strip())
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if any(ch in host for ch in "%${}*") or any(ch.isspace() for ch in host):
        return False
    if any(host == blocked or host.endswith("." + blocked) for blocked in _BLOCKED_URL_HOSTS):
        return False
    if _ASSET_EXT_RE.search(parsed.path):
        return False
    if _API_SEGMENT_RE.search(parsed.path):
        return True
    if parsed.query and "=" in parsed.query:
        return True
    source_host = ""
    if isinstance(source, str) and source.lower().startswith(("http://", "https://")):
        source_host = (urllib.parse.urlparse(source).hostname or "").lower()
    return bool(source_host and host == source_host and parsed.path not in {"", "/"})


# ---------------------------------------------------------------------------
# Key-material patterns
# ---------------------------------------------------------------------------

KEY_WORD = r"(?:key|iv|salt|secret|passphrase|passwd|hmac|nonce|cipher|seed|vector|entropy|token|pepper)"
# Allow the keyword anywhere in the identifier, including at the start
# (e.g. keyFromHex, saltValue), not just as a suffix.
KEY_NAME = rf"(?<![A-Za-z0-9_$])(?:{KEY_WORD}[A-Za-z0-9_$]*|[A-Za-z_$][\w$]*{KEY_WORD}[A-Za-z0-9_$]*)"

_ASSIGN_RE = re.compile(
    rf"(?P<name>{KEY_NAME})\s*[:=]\s*(?P<quote>['\"`])(?P<value>(?:\\.|(?!\2).){{3,400}})(?P=quote)",
    re.I,
)

# Quoted object keys, e.g. {"aes-key": "..."} or config["hmac-secret"] = "..."
_QUOTED_ASSIGN_RE = re.compile(
    rf"""(?P<q1>['"])(?P<name>[A-Za-z0-9_$\- ]{{0,40}}?{KEY_WORD}[A-Za-z0-9_$\- ]{{0,40}}?)(?P=q1)
        \s*(?::|=)\s*
        (?P<q2>['"])(?P<value>(?:\\.|(?!\3).){{3,400}})(?P=q2)""",
    re.I | re.X,
)

_CRYPTO_PARSE_RE = re.compile(
    rf"(?P<name>{KEY_NAME})\s*[:=]\s*CryptoJS\.enc\.(?P<enc>Utf8|Hex|Base64|Latin1)\.parse\(\s*"
    r"(?P<quote>['\"])(?P<value>.*?)(?P=quote)\s*\)",
    re.I,
)

_BYTES_CALL_RE = re.compile(
    r"(?P<fn>Buffer\.from|atob|btoa|Uint8Array\.from|new\s+Uint8Array)\(\s*"
    r"(?P<quote>['\"])(?P<value>.*?)(?P=quote)(?P<tail>[^)]{0,80})\)",
    re.I,
)

_AES_CALL_KEY_RE = re.compile(
    r"(?:CryptoJS\.AES\.(?:encrypt|decrypt)|AES\.(?:encrypt|decrypt))\("
    r"(?P<pre>[\s\S]{0,300}?),\s*"
    r"(?P<quote>['\"])(?P<value>.*?)(?P=quote)",
    re.I,
)

_UINT8_ARRAY_RE = re.compile(
    rf"(?P<name>{KEY_NAME})\s*[:=]\s*(?:new\s+Uint8Array|Uint8Array\.from)\s*\(\s*"
    r"\[(?P<value>[0-9,\s]{3,400})\]\s*\)",
    re.I,
)

_QUOTED_RE_DOC = "Quoted-string scanning is implemented in iter_quoted_strings()."

_CRYPTO_CONTEXT_RE = re.compile(
    r"\b(?:AES|DES|RSA|HMAC|CryptoJS|encrypt|decrypt|cipher|key|iv|salt|secret|"
    r"passphrase|nonce|pbkdf2|openssl|webcrypto|crypto\.subtle)\b",
    re.I,
)

# Contexts where a value named "key" is normally an identifier or a product
# key (analytics, telemetry, merchant config), not encryption key material.
_TELEMETRY_CONTEXT_RE = re.compile(
    r"\b(?:metrics?|analytics|telemetry|sendBeacon|beacon|track(?:ing)?|"
    r"gtag|tag manager|pixel|merchant)\b",
    re.I,
)

# A bare `key` name is weak evidence on its own; require a real crypto
# operation nearby before treating it as encryption material.
_GENERIC_KEY_NAMES = {"key", "data_key", "data_api_key", "public_key_id"}


def is_public_site_key_name(name: str) -> bool:
    """True for identifiers that are public by design (reCAPTCHA site keys,
    Stripe-style publishable keys), as opposed to secret encryption keys."""
    tokens = name_tokens(name)
    flat = re.sub(r"[^a-z0-9]", "", name.lower())
    if tokens & {"site", "publishable"} and "key" in tokens:
        return True
    return (
        flat.endswith("sitekey")
        or flat.endswith("publishablekey")
        or ("recaptcha" in tokens and "key" in tokens)
    )

WEAK_VALUES = {
    "changeme", "change_me", "password", "passw0rd", "secret", "test", "testing",
    "admin", "123456", "12345678", "1234567890", "yourkey", "your_key", "key",
    "iv", "salt", "undefined", "null", "none", "default", "sample", "example",
    "xxxxxxxx", "00000000", "aaaaaaaa",
}


def line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def context_for(text: str, start: int, end: int, radius: int = 150) -> str:
    """Return a compact context snippet, even for one-line minified bundles."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end]
    if len(line) <= 500:
        snippet = line
    else:
        snippet = text[max(line_start, start - radius): min(line_end, end + radius)]
        snippet = "…" + snippet.strip() + "…"
    return snippet.strip()[:600]


_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NAME_SEP_RE = re.compile(r"[^A-Za-z0-9]+")

_KEYWORD_TOKENS = {
    "key", "iv", "salt", "secret", "passphrase", "passwd", "hmac", "nonce",
    "cipher", "seed", "vector", "entropy", "token", "pepper", "private",
    "sign", "signature", "public",
}

# All-lowercase concatenations that tokenization cannot split.
_COMPOUND_HINTS: list[tuple[str, str]] = [
    ("privatekey", "private_key"),
    ("hmacsecret", "hmac_key"),
    ("hmackey", "hmac_key"),
    ("signingkey", "hmac_key"),
    ("saltvalue", "salt"),
    ("ivvalue", "iv"),
    ("noncevalue", "iv"),
    ("initializationvector", "iv"),
    ("apikey", "key_material"),
    ("aeskey", "key_material"),
    ("deskey", "key_material"),
    ("rsakey", "key_material"),
    ("secretkey", "key_material"),
    ("clientsecret", "key_material"),
    ("encryptionkey", "key_material"),
    ("sessionkey", "key_material"),
    ("masterkey", "key_material"),
    ("clientkey", "key_material"),
    ("serverkey", "key_material"),
    ("appkey", "key_material"),
    ("authkey", "key_material"),
    ("accesskey", "key_material"),
    ("refreshkey", "key_material"),
    ("publickey", "key_material"),
]


def name_tokens(name: str) -> set[str]:
    spaced = _CAMEL_SPLIT_RE.sub(" ", name)
    return {
        part.lower()
        for part in _NAME_SEP_RE.split(spaced)
        if part
    }


def infer_ftype(name: str) -> tuple[str, bool]:
    """Map an identifier to a material type. Avoids substring traps like 'monkey'."""
    tokens = name_tokens(name)
    if "private" in tokens and "key" in tokens:
        return "private_key", True
    if "initialization" in tokens and "vector" in tokens:
        return "iv", True
    if tokens & {"iv", "nonce"}:
        return "iv", True
    if "salt" in tokens:
        return "salt", True
    if tokens & {"hmac", "sign", "signature"}:
        return "hmac_key", True
    if tokens & {"key", "secret", "passphrase", "passwd", "pepper"}:
        return "key_material", True
    if tokens & {"token", "seed"}:
        return "token_seed", True

    flat = re.sub(r"[^a-z0-9]", "", name.lower())
    for suffix, ftype in _COMPOUND_HINTS:
        if flat.endswith(suffix) and len(flat) > len(suffix):
            return ftype, True
    return "key_material", bool(tokens & _KEYWORD_TOKENS)


# ---------------------------------------------------------------------------
# Value plausibility (precision gates)
# ---------------------------------------------------------------------------

# A crypto *operation* nearby. Deliberately excludes bare words like "key" or
# "iv", which appear in property names and would defeat the purpose.
STRONG_CRYPTO_CONTEXT_RE = re.compile(
    r"\b(?:AES|DES|3DES|RSA|ECDSA|ECDH|HMAC|HmacSHA\d*|CryptoJS|encrypt|decrypt|"
    r"cipher|createCipher|createDecipher|crypto\.subtle|pbkdf2|scrypt|argon2|"
    r"bcrypt|Salted__|OpenSSL|JSEncrypt|forge|sjcl|nacl)\b",
    re.I,
)

_PLAIN_WORD_RE = re.compile(r"^_*[A-Za-z][A-Za-z0-9_-]*$")
_URLISH_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|//|\.{0,2}/|[A-Za-z]:[\\/])", re.I)
_CODE_PUNCT_RE = re.compile(r"[{}<>;\[\](),]")
_DOTTED_PATH_RE = re.compile(r"^[A-Za-z_$][\w$-]*(?:\.[\w$-]+)+$")
_STRONG_SECRET_NAME_TOKENS = {"passphrase", "password", "passwd", "secret", "pepper", "private"}

# Values that are configured placeholders, not live secrets. Kept (at low
# confidence) so reviewers can see them, but never scored as high-confidence.
_PLACEHOLDERS = {
    "changeme", "change_me", "password", "passw0rd", "test", "testing",
    "admin", "yourkey", "your_key", "key", "iv", "salt", "undefined",
    "null", "none", "default", "sample", "example", "xxxxxxxx", "00000000",
    "aaaaaaaa",
}


def is_identifier_like(value: str) -> bool:
    """True for JS/CSS-style identifiers (``push``, ``_setupEncryptionV5``)."""
    v = value.strip()
    if not _PLAIN_WORD_RE.match(v):
        return False
    return v.startswith("_") or not any(ch.isdigit() for ch in v)


def is_plausible_secret(
    name: str,
    value: str,
    *,
    context: str = "",
    ftype: str = "key_material",
) -> tuple[bool, str]:
    """Reject values that are clearly not key material.

    This is the main defence against bundled-code noise: Babel class
    descriptors (``key:"push"``), CSS class names, font names, schema URLs and
    arbitrary minified snippets all look key-ish to a naive regex.
    """
    v = value.strip()
    if not v:
        return False, "empty"
    if re.search(r"BEGIN [A-Z ]*PRIVATE KEY", v):
        return True, "pem private key"
    if len(v) < 4:
        return False, "too short"
    if "${" in v:
        return False, "template expression, not a literal"
    if _URLISH_RE.match(v):
        return False, "URL or filesystem path"
    if any(ch.isspace() for ch in v):
        return False, "free text"
    if v.lower() in _PLACEHOLDERS:
        return True, "placeholder"
    if _CODE_PUNCT_RE.search(v):
        return False, "code fragment"
    if re.match(r"^#(?:[0-9a-fA-F]{3,8})$", v):
        return False, "CSS color"

    strong_context = bool(STRONG_CRYPTO_CONTEXT_RE.search(context))
    weak_context = bool(_CRYPTO_CONTEXT_RE.search(context))
    if not strong_context and (v.startswith(".") or _DOTTED_PATH_RE.match(v)):
        return False, "dotted identifier/namespace"
    if not strong_context and name.strip().lower() in _GENERIC_KEY_NAMES:
        if not weak_context or _TELEMETRY_CONTEXT_RE.search(context):
            return False, "generic key name without crypto context"
    plain_word = is_identifier_like(v)
    if plain_word:
        tokens = name_tokens(name)
        if tokens & _STRONG_SECRET_NAME_TOKENS and len(v) >= 12:
            return True, ""
        if not strong_context:
            return False, "identifier/class name, not key material"

    # Mostly punctuation with a few letters is code, not a secret.
    alnum = sum(ch.isalnum() for ch in v)
    if alnum < max(4, int(len(v) * 0.5)):
        return False, "punctuation-heavy"

    if _try_hex(v) is None and _try_base64(v) is None:
        # Plain passphrases are fine; require enough length to be meaningful.
        if len(v) < 8:
            return False, "too short to be key material"
    return True, ""


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def unescape_js_string(value: str) -> str:
    def repl(match: re.Match[str]) -> str:
        token = match.group(1)
        if token.startswith("x"):
            return chr(int(token[1:], 16))
        if token.startswith("u"):
            return chr(int(token[1:], 16))
        return {
            "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f",
            "\\": "\\", "'": "'", '"': '"', "`": "`",
        }.get(token, token)

    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)", repl, value)


def _try_hex(value: str) -> bytes | None:
    clean = re.sub(r"[\s:_-]", "", value)
    if len(clean) >= 8 and len(clean) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", clean):
        try:
            return bytes.fromhex(clean)
        except ValueError:
            return None
    return None


def _try_base64(value: str) -> bytes | None:
    clean = re.sub(r"\s+", "", value)
    if len(clean) < 8:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", clean):
        return None
    padded = clean + "=" * (-len(clean) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None


def analyse_value(
    name: str,
    raw_value: str,
    *,
    encoding_hint: str | None = None,
    context: str = "",
) -> dict[str, object]:
    """Classify a candidate key/IV/salt value without executing any JavaScript."""
    value = unescape_js_string(raw_value.strip())
    hint = (encoding_hint or "").lower()

    encoding = "utf-8"
    raw: bytes | None = None

    if re.search(r"BEGIN [A-Z ]*PRIVATE KEY", value):
        encoding = "pem"
        raw = value.encode("utf-8", "replace")
    elif hint in {"hex"}:
        raw = _try_hex(value)
        encoding = "hex"
    elif hint in {"base64"}:
        raw = _try_base64(value)
        encoding = "base64"
    elif hint in {"utf8", "latin1"}:
        raw = value.encode("utf-8", "replace")
        encoding = "utf-8"
    else:
        hex_bytes = _try_hex(value)
        if hex_bytes is not None and len(value) >= 16:
            raw, encoding = hex_bytes, "hex"
        else:
            # Prefer UTF-8 for short readable secrets; fall back to Base64 only
            # when the value clearly looks Base64-ish and the bytes are plausible.
            b64_bytes = _try_base64(value)
            if b64_bytes is not None and (
                any(ch in value for ch in "+/=") or len(value) % 4 == 0 and len(value) >= 24
            ):
                raw, encoding = b64_bytes, "base64"
            else:
                raw, encoding = value.encode("utf-8", "replace"), "utf-8"

    byte_length = len(raw) if raw is not None else None

    pem_private = bool(re.search(r"BEGIN [A-Z ]*PRIVATE KEY", value))
    ftype, keyword_hit = infer_ftype(name)
    if pem_private:
        ftype = "private_key"

    plausible, plausibility_reason = is_plausible_secret(
        name, value, context=context, ftype=ftype
    )

    confidence = 0.55
    notes: list[str] = []
    tokens = name_tokens(name)
    generic_name = name.strip().lower() in _GENERIC_KEY_NAMES or tokens == {"key"}
    strong_context = bool(STRONG_CRYPTO_CONTEXT_RE.search(context))

    if keyword_hit:
        confidence += 0.18
    else:
        notes.append("weak identifier match")
    if strong_context:
        confidence += 0.10
    elif _CRYPTO_CONTEXT_RE.search(context) and not generic_name:
        confidence += 0.05
    if byte_length in {16, 24, 32}:
        confidence += 0.05
        if ftype == "key_material":
            notes.append(f"symmetric key length ({byte_length} bytes)")
    elif ftype == "iv" and byte_length in {8, 12, 16}:
        confidence += 0.05
    elif ftype == "salt" and byte_length in {8, 16, 32}:
        confidence += 0.05

    clean_lower = value.lower().strip()
    if clean_lower in WEAK_VALUES or len(value) < 4:
        confidence -= 0.35
        notes.append("weak/placeholder-looking value")

    if shannon_entropy(value) >= 3.5 and len(value) >= 16:
        confidence += 0.05

    if generic_name and ftype == "key_material":
        confidence = min(confidence, 0.62)
        notes.append("generic key name; confirm cryptographic use")
    if ftype == "key_material" and is_public_site_key_name(name):
        # reCAPTCHA/Stripe-style site keys are meant to be shipped to browsers.
        # Keep the finding for context, but never present it as a secret key.
        confidence = min(confidence, 0.32)
        notes.append("public site key; not secret key material")
    if not strong_context and _TELEMETRY_CONTEXT_RE.search(context):
        confidence = min(confidence, 0.42)
        notes.append("telemetry/analytics context, not encryption")

    if not plausible:
        confidence = 0.15
        notes.append("not key material: " + plausibility_reason)

    return {
        "ftype": ftype,
        "value": value,
        "encoding": encoding,
        "byte_length": byte_length,
        "confidence": max(0.10, min(0.98, confidence)),
        "plausible": plausible,
        "keyword_hit": keyword_hit,
        "reason": plausibility_reason,
        "notes": "; ".join(notes),
    }


class _StringSpan:
    """Minimal match-like object for a quoted string literal."""

    __slots__ = ("_start", "_end", "value")

    def __init__(self, start: int, end: int, value: str) -> None:
        self._start = start
        self._end = end
        self.value = value

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def group(self, name: str | int = 0) -> str:
        return self.value


def iter_quoted_strings(
    text: str, *, min_len: int = 16, max_len: int = 128
):
    """Yield quoted string spans in linear time.

    A regex like ``(['"])(.*?)\\1`` backtracks catastrophically on multi-MB
    minified bundles. This scanner walks the text once and stops at the first
    unescaped matching quote, leaving the next character after it.
    """
    length = len(text)
    index = 0
    while index < length:
        quote = text[index]
        if quote not in "'\"`":
            index += 1
            continue
        cursor = index + 1
        limit = min(length, index + 1 + max_len * 2)
        closed = False
        while cursor < limit:
            char = text[cursor]
            if char == "\\":
                cursor += 2
                continue
            if char == quote:
                value = text[index + 1:cursor]
                if min_len <= len(value) <= max_len:
                    yield _StringSpan(index, cursor + 1, value)
                index = cursor + 1
                closed = True
                break
            if char == "\n" and quote != "`":
                # Unterminated single/double quoted string; resynchronise.
                index += 1
                closed = True
                break
            cursor += 1
        if not closed:
            index += 1



# Exported patterns used by scanner.py
assign_re = _ASSIGN_RE
quoted_assign_re = _QUOTED_ASSIGN_RE
crypto_parse_re = _CRYPTO_PARSE_RE
bytes_call_re = _BYTES_CALL_RE
aes_call_key_re = _AES_CALL_KEY_RE
uint8_array_re = _UINT8_ARRAY_RE
crypto_context_re = _CRYPTO_CONTEXT_RE
strong_crypto_context_re = STRONG_CRYPTO_CONTEXT_RE
telemetry_context_re = _TELEMETRY_CONTEXT_RE
