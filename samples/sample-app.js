/* Sample bundle used by tests and the UI demo.
 * Intentionally contains crypto-looking material. Do not use these keys. */

var CryptoJS = window.CryptoJS;

var config = {
  // Obvious placeholders should be scored lower.
  apiKey: "changeme",
  aesKey: "S3cr3tKeyForDemoOnly!",
  aesIv: "0123456789abcdef",
  hmacSecret: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  salt: "5a1b2c3d4e5f6071",
  privateKey: "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-----END PRIVATE KEY-----",
};

var keyFromHex = CryptoJS.enc.Hex.parse("00112233445566778899aabbccddeeff");
var keyFromUtf8 = CryptoJS.enc.Utf8.parse("another-demo-passphrase");
var keyFromBase64 = CryptoJS.enc.Base64.parse("c2FtcGxlLWtleS1tYXRlcmlhbC0xMjM0NTY3OA==");

var rawKey = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

var quotedOptions = {
  "aes-key": "00112233445566778899aabbccddeeff",
  "hmac-secret": "another-demo-secret-value",
  "iv-value": "abcdef0123456789",
};

var payload = CryptoJS.AES.encrypt(
  JSON.stringify({ hello: "world" }),
  "literal-key-passed-inline"
).toString();

var request = {
  REQUEST_DATA: "",
  REQUEST_TOKEN: "",
  url: "https://app.example.com/api/v2/login",
  path: "/api/v2/secure/encrypt",
};

function decryptResponse(encryptedPayload, iv, secret) {
  var decipher = CryptoJS.AES.decrypt(encryptedPayload, CryptoJS.enc.Utf8.parse(secret), {
    iv: CryptoJS.enc.Hex.parse(iv),
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  return decipher.toString(CryptoJS.enc.Utf8);
}

function signRequest(body) {
  return CryptoJS.HmacSHA256(body, config.hmacSecret).toString(CryptoJS.enc.Hex);
}

var sampleJwt =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJlLWRlbW8";
var md5Hash = "5d41402abc4b2a76b9719d911017c592";
