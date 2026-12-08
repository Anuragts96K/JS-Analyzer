#!/usr/bin/env node
/* Smoke test for the browser-side scanner (static/scanner.js).
 *
 * Run from the project root:  node tests/browser-smoke.js
 * It scores the same deliberately vulnerable fixture used by demo/verify.py.
 */
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const scanner = require("../static/scanner.js");
const demoDir = path.join(__dirname, "..", "demo", "vuln-app");
const truth = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "demo", "ground-truth.json"), "utf8"));

const docs = ["app.js", "vendor.js", "index.html"].map((name) => ({
  source: name,
  text: fs.readFileSync(path.join(demoDir, name), "utf8"),
}));

const report = scanner.scanDocuments(docs, { project: "browser-smoke" });
const normalize = (value) => String(value).replace(/\s+/g, "").toLowerCase();
const keyFindings = report.findings.filter((finding) => scanner.KEY_TYPES.has(finding.ftype));

for (const secret of truth.secrets) {
  const finding = keyFindings.find((candidate) => normalize(candidate.value) === normalize(secret.value));
  assert(finding, `missing planted secret: ${secret.id}`);
  assert.strictEqual(finding.ftype, secret.ftype, `${secret.id} type`);
}

const decoyValues = new Set(truth.decoys.map(normalize));
for (const finding of report.findings) {
  if (scanner.KEY_TYPES.has(finding.ftype) || finding.ftype === "endpoint") {
    assert(!decoyValues.has(normalize(finding.value)), `decoy flagged: ${finding.value}`);
  }
}

for (const algorithm of truth.expected_algorithms) assert(report.stats.algorithms.includes(algorithm), `algorithm ${algorithm}`);
for (const mode of truth.expected_modes) assert(report.stats.modes.includes(mode), `mode ${mode}`);
for (const library of truth.expected_libraries) assert(report.stats.libraries.includes(library), `library ${library}`);
for (const envelope of truth.expected_envelopes) assert(report.stats.envelopes.includes(envelope), `envelope ${envelope}`);
assert(report.findings.some((finding) => finding.ftype === "jwt"), "jwt missing");
assert(
  report.findings.some((finding) => finding.ftype === "endpoint" && normalize(finding.value) === normalize(truth.expected_endpoints[0])),
  "endpoint missing"
);

console.log(
  `Browser scanner smoke test PASS: ${report.stats.findings} findings, ` +
    `${keyFindings.length} key-material findings, ${report.stats.sources} sources`
);
