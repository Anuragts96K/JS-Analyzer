"""Tests for JS Analyzer. Run from the project root:

    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from jsanalyzer import fetcher, rules, scanner  # noqa: E402
from jsanalyzer.models import SourceDocument  # noqa: E402
from jsanalyzer.report import to_markdown  # noqa: E402

SAMPLE = (ROOT / "samples" / "sample-app.js").read_text(encoding="utf-8")


def scan_sample():
    report = scanner.scan_documents(
        [SourceDocument(source="sample-app.js", text=SAMPLE)], project="sample"
    )
    return report


class AnalysisTests(unittest.TestCase):
    def test_hex_encoding_and_length(self):
        info = rules.analyse_value("aesKey", "00112233445566778899aabbccddeeff")
        self.assertEqual(info["encoding"], "hex")
        self.assertEqual(info["byte_length"], 16)
        self.assertEqual(info["ftype"], "key_material")

    def test_base64_encoding(self):
        info = rules.analyse_value("hmacSecret", "c2FtcGxlLWtleS1tYXRlcmlhbC0xMjM0NTY3OA==")
        self.assertEqual(info["encoding"], "base64")
        self.assertEqual(info["byte_length"], 28)

    def test_iv_and_salt_classification(self):
        self.assertEqual(rules.analyse_value("aesIv", "0123456789abcdef")["ftype"], "iv")
        self.assertEqual(rules.analyse_value("salt", "5a1b2c3d4e5f6071")["ftype"], "salt")

    def test_weak_value_scores_lower(self):
        weak = rules.analyse_value("apiKey", "changeme", context="AES key")
        strong = rules.analyse_value("apiKey", "S3cr3tKeyForDemoOnly!", context="AES key")
        self.assertLess(weak["confidence"], strong["confidence"])

    def test_pem_private_key_detected(self):
        info = rules.analyse_value(
            "privateKey",
            "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-----END PRIVATE KEY-----",
        )
        self.assertEqual(info["ftype"], "private_key")
        self.assertEqual(info["encoding"], "pem")

    def test_name_classification_tokens(self):
        self.assertEqual(rules.infer_ftype("aesKey")[0], "key_material")
        self.assertEqual(rules.infer_ftype("keyFromHex")[0], "key_material")
        self.assertEqual(rules.infer_ftype("hmacSecret")[0], "hmac_key")
        self.assertEqual(rules.infer_ftype("aesIv")[0], "iv")
        self.assertEqual(rules.infer_ftype("privateKey")[0], "private_key")
        self.assertEqual(rules.infer_ftype("initializationVector")[0], "iv")
        self.assertEqual(rules.infer_ftype("apikey")[0], "key_material")
        self.assertFalse(rules.infer_ftype("monkey")[1])
        self.assertFalse(rules.infer_ftype("archive")[1])

    def test_entropy(self):
        self.assertLess(rules.shannon_entropy("aaaaaaaa"), 1.0)
        self.assertGreater(rules.shannon_entropy("a8f3k2m9q1z7"), 3.0)


class ScannerTests(unittest.TestCase):
    def test_babel_class_descriptors_are_not_keys(self):
        text = (
            '_createClass(A,[{key:"push",value:function(){}},'
            '{key:"toString",value:function(){}},'
            '{key:"_setupEncryption",value:function(){}}]);'
        )
        report = scanner.scan_documents([SourceDocument(source="vendor.js", text=text)])
        self.assertFalse([f for f in report.findings if f.ftype in scanner.KEY_TYPES])

    def test_identifier_values_are_not_high_entropy_secrets(self):
        text = (
            'var cryptoHelper = 1;\n'
            'var eventName = "_freeModeNoMomentumRelease";\n'
            'CryptoJS.AES.encrypt("x", "y");\n'
        )
        report = scanner.scan_documents([SourceDocument(source="a.js", text=text)])
        self.assertFalse(any(f.value == "_freeModeNoMomentumRelease" for f in report.findings))

    def test_high_entropy_literal_still_found(self):
        # 32-byte Base64 value: opaque literals are only surfaced at real
        # symmetric-key/HMAC lengths, so the fixture must use one.
        text = (
            'var opaque = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";\n'
            'var out = CryptoJS.AES.encrypt("payload", opaque);\n'
        )
        report = scanner.scan_documents([SourceDocument(source="a.js", text=text)])
        self.assertTrue(
            any(f.name == "high_entropy_literal" and f.byte_length == 32 for f in report.findings)
        )

    def test_public_site_key_is_demoted_below_real_keys(self):
        text = (
            'var internalUserApiHashingKey = "P2@G2#N201684728499";\n'
            'var recaptchaSiteKey = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI";\n'
            'var apiHashingKey = "22CSMTOOL2022";\n'
            'var encryptIV = "26102021@qwI";\n'
            'window.CryptoJS = {}; var wc = window.crypto;\n'
        )
        report = scanner.scan_documents([SourceDocument(source="main.js", text=text)])
        by_name = {f.name: f for f in report.findings}
        self.assertLessEqual(by_name["recaptchaSiteKey"].confidence, 0.32)
        self.assertIn("public site key", by_name["recaptchaSiteKey"].notes)
        order = [f.name for f in report.findings]
        self.assertLess(order.index("internalUserApiHashingKey"), order.index("recaptchaSiteKey"))
        self.assertLess(order.index("apiHashingKey"), order.index("recaptchaSiteKey"))
        self.assertLess(order.index("encryptIV"), order.index("recaptchaSiteKey"))
        # Generic library-presence noise must not bury embedded key material.
        self.assertLess(order.index("internalUserApiHashingKey"), order.index("CryptoJS"))
        self.assertLess(order.index("apiHashingKey"), order.index("WebCrypto"))

    def test_names_with_keyword_substrings_are_ignored(self):
        text = (
            'this.defaultPivotStyle = "PivotStyleMedium4";\n'
            'var monkey = "banana";\n'
            'var keyboard = "boolean";\n'
            'var archive = "/tmp/archive";\n'
            'var fontName = "Psalter_Pahlavi";\n'
        )
        report = scanner.scan_documents([SourceDocument(source="a.js", text=text)])
        self.assertFalse([f for f in report.findings if f.ftype in scanner.KEY_TYPES])

    def test_doc_font_and_namespace_urls_are_not_endpoints(self):
        text = (
            'var a = "http://www.w3.org/2000/svg";\n'
            'var b = "https://fonts.gstatic.com/s/x.woff2";\n'
            'var c = "https://github.com/twbs/bootstrap/blob/main/LICENSE";\n'
            'var d = "/api/v1/login";\n'
            'var e = "https://bugs.webkit.org/show_bug.cgi?id=44721";\n'
        )
        report = scanner.scan_documents([SourceDocument(source="a.js", text=text)])
        endpoints = {f.value for f in report.findings if f.ftype == "endpoint"}
        self.assertIn("/api/v1/login", endpoints)
        self.assertNotIn("http://www.w3.org/2000/svg", endpoints)
        self.assertNotIn("https://fonts.gstatic.com/s/x.woff2", endpoints)
        self.assertNotIn("https://github.com/twbs/bootstrap/blob/main/LICENSE", endpoints)
        self.assertNotIn("https://bugs.webkit.org/show_bug.cgi?id=44721", endpoints)

    def test_telemetry_metrics_key_is_not_a_secret(self):
        text = (
            'navigator.sendBeacon("/m", {metrics: {key: '
            '"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}});\n'
        )
        report = scanner.scan_documents([SourceDocument(source="checkout.js", text=text)])
        self.assertFalse(any(f.value.startswith("AAECAw") for f in report.findings))

    def test_packed_string_table_url_stops_at_semicolon(self):
        text = (
            'var packed = "enabled;https://pdf-converter.demo.local/v1/convert;'
            'exportPdf_tokenUrl;responseText";\n'
        )
        report = scanner.scan_documents([SourceDocument(source="vendor.js", text=text)])
        endpoints = {f.value for f in report.findings if f.ftype == "endpoint"}
        self.assertIn("https://pdf-converter.demo.local/v1/convert", endpoints)
        self.assertFalse(any("exportPdf_tokenUrl" in value for value in endpoints))

    def test_sample_findings_cover_core_types(self):
        report = scan_sample()
        types = {f.ftype for f in report.findings}
        for expected in {
            "algorithm", "mode", "library", "envelope",
            "key_material", "iv", "salt", "hmac_key",
            "private_key", "endpoint", "jwt",
        }:
            self.assertIn(expected, types, f"missing finding type: {expected}")

    def test_algorithms_and_modes(self):
        stats = scan_sample().stats
        self.assertIn("AES", stats["algorithms"])
        self.assertIn("CBC", stats["modes"])
        self.assertIn("CryptoJS", stats["libraries"])
        self.assertIn("REQUEST_DATA", stats["envelopes"])

    def test_hex_parsed_key_has_byte_length(self):
        report = scan_sample()
        key = next(f for f in report.findings if f.name == "keyFromHex")
        self.assertEqual(key.encoding, "hex")
        self.assertEqual(key.byte_length, 16)

    def test_byte_array_is_hex_rendered(self):
        report = scan_sample()
        raw = next(f for f in report.findings if f.name == "rawKey")
        self.assertEqual(raw.encoding, "bytes")
        self.assertEqual(raw.byte_length, 16)
        self.assertTrue(raw.value.startswith("01 02 03 04"))

    def test_inline_aes_key_is_found(self):
        report = scan_sample()
        names = {f.name for f in report.findings}
        self.assertIn("aes_call_key", names)

    def test_jwt_and_endpoint(self):
        report = scan_sample()
        self.assertTrue(any(f.ftype == "jwt" for f in report.findings))
        self.assertTrue(any(f.ftype == "endpoint" for f in report.findings))

    def test_quoted_object_keys(self):
        report = scan_sample()
        by_name = {f.name: f for f in report.findings}
        self.assertIn("aes-key", by_name)
        self.assertEqual(by_name["aes-key"].byte_length, 16)
        self.assertIn("hmac-secret", by_name)
        self.assertEqual(by_name["hmac-secret"].ftype, "hmac_key")

    def test_placeholder_key_has_low_confidence(self):
        report = scan_sample()
        api = next(f for f in report.findings if f.name == "apiKey")
        self.assertLess(api.confidence, 0.6)

    def test_dedupe_merges_occurrences(self):
        text = 'var aesKey = "00112233445566778899aabbccddeeff";\n' * 3
        report = scanner.scan_documents([SourceDocument(source="dup.js", text=text)])
        keys = [f for f in report.findings if f.name == "aesKey"]
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0].occurrences, 3)
        self.assertEqual(sorted(keys[0].lines), [1, 2, 3])

    def test_scan_does_not_raise_on_binaryish_text(self):
        text = "\x00\x01\x02 abc AES key 'x'\xff"
        report = scanner.scan_documents([SourceDocument(source="bin.js", text=text)])
        self.assertIsInstance(report.stats, dict)

    def test_markdown_report(self):
        report = scan_sample()
        markdown = to_markdown(report)
        self.assertIn("# JS Analyzer", markdown)
        self.assertIn("**Project:** sample", markdown)
        self.assertIn("Key material", markdown)


class FetcherTests(unittest.TestCase):
    def test_extract_html_scripts_and_inline(self):
        html = (
            '<html><script src="/static/a.js"></script>'
            '<script type="application/json">{"a":1}</script>'
            '<script>var x = 1;</script></html>'
        )
        scripts, inline = fetcher.extract_html(html, "https://app.example.com/page")
        self.assertEqual(scripts, ["https://app.example.com/static/a.js"])
        self.assertEqual(len(inline), 1)
        self.assertIn("var x", inline[0].text)

    def test_blank_inline_scripts_keeps_lines(self):
        html = '<html>\n<script>var aesKey = "x";</script>\n</html>'
        blanked = fetcher.blank_inline_scripts(html)
        self.assertNotIn("aesKey", blanked)
        self.assertEqual(blanked.count("\n"), html.count("\n"))
        self.assertIn("<script>", blanked)

    def test_source_map_sources_content(self):
        payload = {
            "version": 3,
            "sources": ["src/crypto.js"],
            "sourcesContent": ['var aesKey = "00112233445566778899aabbccddeeff";'],
        }
        docs = fetcher.parse_source_map(json.dumps(payload), "https://app.example.com/main.js.map")
        self.assertEqual(len(docs), 1)
        self.assertIn("src/crypto.js", docs[0].source)

    def test_har_request_response(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "url": "https://app.example.com/api/login",
                            "postData": {"text": '{"REQUEST_DATA":"abc"}'},
                        },
                        "response": {
                            "content": {"text": '{"RESPONSE_DATA":"def"}', "mimeType": "application/json"}
                        },
                    }
                ]
            }
        }
        docs, errors = fetcher.parse_har(json.dumps(har))
        self.assertEqual(errors, [])
        self.assertEqual(len(docs), 2)
        self.assertIn("REQUEST_DATA", docs[0].text)
        self.assertIn("RESPONSE_DATA", docs[1].text)

    def test_resolve_url_skips_data_uris(self):
        self.assertEqual(fetcher.resolve_url("https://a.test/", "data:text/js,1"), "")
        self.assertEqual(
            fetcher.resolve_url("https://a.test/x/", "app.js"), "https://a.test/x/app.js"
        )

    def test_public_mode_blocks_loopback_fetch(self):
        original = fetcher._PUBLIC_MODE
        try:
            fetcher._PUBLIC_MODE = True
            result = fetcher.fetch_url("http://127.0.0.1:9/admin", timeout=1)
            self.assertIn("blocked non-public address", result.error)
            self.assertIn("blocked", fetcher._blocked_public_url("http://localhost:8000/"))
            self.assertIn("blocked", fetcher._blocked_public_url("http://169.254.169.254/latest/meta-data/"))
        finally:
            fetcher._PUBLIC_MODE = original


class ServerTests(unittest.TestCase):
    def test_static_paths_are_confined(self):
        from jsanalyzer.server import _safe_static_path

        self.assertIsNotNone(_safe_static_path("/static/style.css"))
        self.assertIsNotNone(_safe_static_path("/static/style.css?v=1"))
        self.assertIsNone(_safe_static_path("/static/../jsanalyzer/cli.py"))
        self.assertIsNone(_safe_static_path("/../app.py"))

    def test_api_sends_cors_headers_for_hosted_ui(self):
        import http.client
        import threading
        from http.server import ThreadingHTTPServer

        from jsanalyzer.server import AnalyzerHandler

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), AnalyzerHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            port = httpd.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", "/api/health")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("Access-Control-Allow-Origin"), "*")
            resp.read()
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("OPTIONS", "/api/scan", headers={"Origin": "https://example.github.io", "Access-Control-Request-Method": "POST"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 204)
            self.assertEqual(resp.getheader("Access-Control-Allow-Origin"), "*")
            self.assertIn("POST", resp.getheader("Access-Control-Allow-Methods") or "")
            resp.read()
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
