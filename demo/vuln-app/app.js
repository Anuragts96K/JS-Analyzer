/* Deliberately vulnerable client-side crypto demo.
 *
 * Every key, IV, salt and secret here is fake and was planted so that
 * JS Analyzer can be scored against a known ground truth. Do not reuse
 * any of these values, and do not copy this pattern into real software.
 *
 * The vulnerability being demonstrated is the classic one: the application
 * ships its encryption key in the JavaScript bundle, so anyone who can load
 * the page can recover the key and decrypt the traffic.
 */
(function () {
  "use strict";

  var CryptoJS = window.CryptoJS || null;

  // ---------------------------------------------------------------------
  // Planted secret material
  // ---------------------------------------------------------------------

  // AES-128 key (16 bytes) and IV (16 bytes), hex encoded.
  var AES_KEY_HEX = "6f1c2a9b4d8e7f3a5c0b1d2e3f4a5b6c";
  var AES_IV_HEX = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

  // HMAC-SHA256 signing key (32 bytes, hex encoded).
  var hmacSecret = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

  // PBKDF2 salt and a human passphrase.
  var salt = "5d41402abc4b2a76b9719d911017c592";
  var passphrase = "S3cr3t-Passphrase-For-Demo!";

  // A private key pasted into the bundle (fake, truncated, still key-shaped).
  var pemPrivateKey = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----";

  // Base64 key unwrapped with atob() at runtime.
  var keyFromBase64 = atob("c3VwZXItc2VjcmV0LWtleS0xMjM0NTY3OA==");

  // Raw byte-array key.
  var rawKey = new Uint8Array([
    31, 46, 61, 76, 91, 106, 121, 136, 151, 166, 181, 196, 211, 226, 241, 0
  ]);

  // Configuration object with quoted key names.
  var quotedOptions = {
    "aes-key": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
    "hmac-secret": "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
    "iv-value": "0011223344556677"
  };

  // ---------------------------------------------------------------------
  // Endpoints / envelope fields
  // ---------------------------------------------------------------------

  var apiBase = "https://api.demo.local/v1/login";
  var authEndpoint = "/api/v1/auth/encrypt";

  var envelopeTemplate = {
    REQUEST_DATA: "",
    RESPONSE_DATA: "",
    REQUEST_TOKEN: ""
  };

  var sampleJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vLXVzZXIiLCJyb2xlIjoiYWRtaW4ifQ.c2lnbmF0dXJlLWRlbW8";

  // ---------------------------------------------------------------------
  // Application logic
  // ---------------------------------------------------------------------

  function hexToBytes(hex) {
    var out = [];
    for (var i = 0; i < hex.length; i += 2) {
      out.push(parseInt(hex.substr(i, 2), 16));
    }
    return out;
  }

  // Toy stream cipher: XOR with the embedded key, then Base64. It is only
  // here so the demo page works without any external library. It is exactly
  // as broken as shipping the key in the bundle.
  function xorEncrypt(text, hexKey) {
    var keyBytes = hexToBytes(hexKey);
    var out = "";
    for (var i = 0; i < text.length; i++) {
      out += String.fromCharCode(text.charCodeAt(i) ^ keyBytes[i % keyBytes.length]);
    }
    return btoa(out);
  }

  function buildLoginRequest(username, password) {
    var plaintext = JSON.stringify({
      username: username,
      password: password,
      ts: Date.now()
    });
    return {
      REQUEST_DATA: xorEncrypt(plaintext, AES_KEY_HEX),
      REQUEST_TOKEN: AES_IV_HEX
    };
  }

  // "Production path" retained in the bundle. It uses the same embedded key.
  function decryptWithCryptoJs(cipherText) {
    if (!CryptoJS) {
      return "";
    }
    var key = CryptoJS.enc.Hex.parse(AES_KEY_HEX);
    var iv = CryptoJS.enc.Hex.parse(AES_IV_HEX);
    var decrypted = CryptoJS.AES.decrypt(cipherText, key, {
      iv: iv,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7
    });
    return decrypted.toString(CryptoJS.enc.Utf8);
  }

  function signRequest(body) {
    if (!CryptoJS) {
      return "";
    }
    return CryptoJS.HmacSHA256(body, hmacSecret).toString(CryptoJS.enc.Hex);
  }

  async function encryptWithWebCrypto(plaintext) {
    var keyBytes = new Uint8Array(hexToBytes(AES_KEY_HEX));
    var key = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    var iv = crypto.getRandomValues(new Uint8Array(12));
    return crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv },
      key,
      new TextEncoder().encode(plaintext)
    );
  }

  function deriveKey(password) {
    // Uses the embedded salt and passphrase.
    return CryptoJS.PBKDF2(password, salt, { keySize: 256 / 32, iterations: 1000 });
  }

  window.demoCrypto = {
    buildLoginRequest: buildLoginRequest,
    decryptWithCryptoJs: decryptWithCryptoJs,
    encryptWithWebCrypto: encryptWithWebCrypto,
    deriveKey: deriveKey,
    signRequest: signRequest,
    unusedMaterial: [passphrase, keyFromBase64, rawKey, pemPrivateKey, quotedOptions]
  };

  window.addEventListener("DOMContentLoaded", function () {
    var form = document.getElementById("login-form");
    if (!form) {
      return;
    }
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var username = document.getElementById("username").value;
      var password = document.getElementById("password").value;
      var request = buildLoginRequest(username, password);
      var signature = signRequest(JSON.stringify(request));
      if (signature) {
        request.REQUEST_TOKEN = signature;
      }
      document.getElementById("request-output").textContent = JSON.stringify(
        { url: apiBase + authEndpoint, body: request },
        null,
        2
      );
    });
  });
})();
