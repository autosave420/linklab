const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../linklab.js");

const ids = (r) => r.findings.map((f) => f.id);

test("punycode decodes the classic apple homograph", () => {
  assert.equal(L.decodePunycode("80ak6aa92e"), "\u0430\u0440\u0440\u04cf\u0435");
});

test("registrable domain honours multi-label suffixes", () => {
  assert.equal(L.registrableDomain("a.b.example.co.uk"), "example.co.uk");
  assert.equal(L.registrableDomain("login.secure.paypal.com"), "paypal.com");
  assert.equal(L.registrableDomain("example.com"), "example.com");
});

test("text before @ is a username, not the host", () => {
  const r = L.analyze("https://apple.com@evil.co/session");
  assert.equal(r.facts.hostAscii, "evil.co");
  assert.equal(r.facts.userinfo, "apple.com");
  assert.equal(r.verdict.level, "high");
  assert.ok(ids(r).includes("userinfo"));
});

test("punycode host is decoded and reported", () => {
  const r = L.analyze("https://xn--80ak6aa92e.com/");
  assert.equal(r.facts.hostUnicode, "\u0430\u0440\u0440\u04cf\u0435.com");
  assert.equal(r.skeletonHost, "apple.com");
  assert.ok(ids(r).includes("punycode"));
  assert.ok(ids(r).includes("confusable"));
});

test("mixed scripts are flagged", () => {
  const r = L.analyze("https://\u0430pple.com/verify");
  assert.ok(ids(r).includes("mixed-script"));
  assert.equal(r.verdict.level, "high");
});

test("digits used as letters are flagged", () => {
  const r = L.analyze("https://paypa1.com/");
  assert.ok(ids(r).includes("digit-substitution"));
  assert.equal(r.verdict.level, "high");
});

test("brand in a subdomain does not make it the domain", () => {
  const r = L.analyze("https://paypal.com.security-update.evil.co/");
  assert.equal(r.facts.registrable, "evil.co");
  assert.ok(ids(r).includes("brand-subdomain"));
});

test("brand buried inside the registrable name is flagged", () => {
  const r = L.analyze("https://paypal-secure-login.top/verify");
  assert.equal(r.facts.registrable, "paypal-secure-login.top");
  assert.ok(ids(r).includes("brand-in-label"));
});

test("plain https link is not promoted to high", () => {
  const r = L.analyze("https://www.example.org/about");
  assert.equal(r.verdict.level, "low");
});

test("http is medium and the reason is encryption", () => {
  const r = L.analyze("http://example.org/");
  assert.equal(r.verdict.level, "medium");
  assert.ok(ids(r).includes("no-tls"));
});

test("ip literal is parsed without suffix noise", () => {
  const r = L.analyze("http://192.168.1.10/admin");
  assert.equal(r.facts.isIp, true);
  assert.ok(ids(r).includes("ip"));
  assert.ok(!ids(r).includes("suffix-unknown"));
});

test("lookalike dots split into real labels", () => {
  const r = L.analyze("https://apple.com\u3002evil.co/");
  assert.equal(r.facts.hostAscii, "apple.com.evil.co");
  assert.equal(r.facts.registrable, "evil.co");
  assert.ok(ids(r).includes("dot-variant"));
});

test("backslashes are normalised like a browser would", () => {
  const r = L.analyze("https://example.com\\@evil.co/");
  assert.equal(r.facts.hostAscii, "example.com");
  assert.ok(ids(r).includes("backslash"));
});

test("invisible characters are removed and reported", () => {
  const r = L.analyze("https://exam\u200bple.com/");
  assert.equal(r.facts.hostAscii, "example.com");
  assert.ok(ids(r).includes("hidden-chars"));
});

test("missing scheme is assumed https and noted", () => {
  const r = L.analyze("example.com/login");
  assert.equal(r.facts.scheme, "https");
  assert.match(r.facts.notes.join(","), /scheme assumed/);
});

test("damerau distance counts a transposition as one edit", () => {
  assert.equal(L.damerau("paypal", "paypal"), 0);
  assert.equal(L.damerau("paypal", "paypla"), 1);
  assert.equal(L.damerau("paypal", "paypa1"), 1);
});

test("batch mode keeps one row per link", () => {
  const rows = L.batch("https://a.example\nhttps://apple.com@evil.co\n\n");
  assert.equal(rows.length, 2);
  assert.equal(rows[1].registrable, "evil.co");
});
