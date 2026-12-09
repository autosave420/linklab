/*
 * LinkLab 鈥?local link forensics.
 *
 * Everything here runs on the string you paste. No network, no reputation feed,
 * no page fetching. The job is narrow and checkable: given a link, work out where
 * a browser would actually take you, and show the parts that are designed to be
 * misread.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.LinkLab = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  /* ------------------------------------------------------------------ *
   * Punycode (RFC 3492) decode. Browsers hide this behind xn-- labels;
   * we do it ourselves so the decoded text can be inspected.
   * ------------------------------------------------------------------ */

  var PUNY_BASE = 36, PUNY_TMIN = 1, PUNY_TMAX = 26, PUNY_SKEW = 38,
      PUNY_DAMP = 700, PUNY_INITIAL_BIAS = 72, PUNY_INITIAL_N = 128;

  function punyAdapt(delta, numPoints, firstTime) {
    delta = firstTime ? Math.floor(delta / PUNY_DAMP) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    var k = 0;
    while (delta > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) >> 1) {
      delta = Math.floor(delta / (PUNY_BASE - PUNY_TMIN));
      k += PUNY_BASE;
    }
    return k + Math.floor(((PUNY_BASE - PUNY_TMIN + 1) * delta) / (delta + PUNY_SKEW));
  }

  function punyDigit(cp) {
    if (cp >= 0x30 && cp <= 0x39) return cp - 22;      // 0-9 -> 26-35
    if (cp >= 0x41 && cp <= 0x5a) return cp - 0x41;    // A-Z -> 0-25
    if (cp >= 0x61 && cp <= 0x7a) return cp - 0x61;    // a-z -> 0-25
    return PUNY_BASE;
  }

  function decodePunycode(input) {
    var output = [];
    var basic = input.lastIndexOf("-");
    var index = 0;
    if (basic > 0) {
      for (var j = 0; j < basic; j++) {
        var code = input.charCodeAt(j);
        if (code >= 0x80) return null;
        output.push(code);
      }
      index = basic + 1;
    }
    var n = PUNY_INITIAL_N, i = 0, bias = PUNY_INITIAL_BIAS;
    while (index < input.length) {
      var oldi = i, w = 1;
      for (var k = PUNY_BASE; ; k += PUNY_BASE) {
        if (index >= input.length) return null;
        var digit = punyDigit(input.charCodeAt(index++));
        if (digit >= PUNY_BASE) return null;
        if (digit > Math.floor((0x7fffffff - i) / w)) return null;
        i += digit * w;
        var t = k <= bias ? PUNY_TMIN : (k >= bias + PUNY_TMAX ? PUNY_TMAX : k - bias);
        if (digit < t) break;
        if (w > Math.floor(0x7fffffff / (PUNY_BASE - t))) return null;
        w *= PUNY_BASE - t;
      }
      var out = output.length + 1;
      bias = punyAdapt(i - oldi, out, oldi === 0);
      if (Math.floor(i / out) > 0x7fffffff - n) return null;
      n += Math.floor(i / out);
      i %= out;
      output.splice(i, 0, n);
      i++;
    }
    try {
      return String.fromCodePoint.apply(null, output);
    } catch (e) {
      return null;
    }
  }

  /* ------------------------------------------------------------------ *
   * Script detection and confusable skeletons.
   * ------------------------------------------------------------------ */

  function scriptOf(cp) {
    if (cp <= 0x7f) {
      if ((cp >= 0x30 && cp <= 0x39)) return "digit";
      if (cp >= 0x41 && cp <= 0x5a) return "latin";
      if (cp >= 0x61 && cp <= 0x7a) return "latin";
      return "ascii";
    }
    if (cp >= 0x0300 && cp <= 0x036f) return "mark";
    if (cp >= 0x0400 && cp <= 0x052f) return "cyrillic";
    if (cp >= 0x1c80 && cp <= 0x1c88) return "cyrillic";
    if (cp >= 0x2de0 && cp <= 0x2dff) return "cyrillic";
    if (cp >= 0xa640 && cp <= 0xa69f) return "cyrillic";
    if (cp >= 0x0370 && cp <= 0x03ff) return "greek";
    if (cp >= 0x1f00 && cp <= 0x1fff) return "greek";
    if (cp >= 0x0530 && cp <= 0x058f) return "armenian";
    if (cp >= 0x0590 && cp <= 0x05ff) return "hebrew";
    if (cp >= 0x0600 && cp <= 0x06ff) return "arabic";
    if (cp >= 0x0750 && cp <= 0x077f) return "arabic";
    if (cp >= 0x0900 && cp <= 0x097f) return "devanagari";
    if (cp >= 0x0e00 && cp <= 0x0e7f) return "thai";
    if (cp >= 0x3040 && cp <= 0x30ff) return "kana";
    if (cp >= 0x4e00 && cp <= 0x9fff) return "han";
    if (cp >= 0xac00 && cp <= 0xd7af) return "hangul";
    if ((cp >= 0x00c0 && cp <= 0x024f) || (cp >= 0x1e00 && cp <= 0x1eff)) return "latin";
    if (cp >= 0xff01 && cp <= 0xff5e) return "fullwidth";
    if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0xfeff) return "invisible";
    if (cp >= 0x202a && cp <= 0x202e) return "bidi";
    if (cp >= 0x2066 && cp <= 0x2069) return "bidi";
    return "other";
  }

  // Letters from other scripts that are drawn almost identically to Latin ones.
  var CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u04cf": "l", "\u04af": "y", "\u04e1": "e",
    "\u0410": "a", "\u0412": "b", "\u0415": "e", "\u041a": "k", "\u041c": "m",
    "\u041d": "h", "\u041e": "o", "\u0420": "p", "\u0421": "c", "\u0422": "t",
    "\u0425": "x", "\u0423": "y",
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b7": "n", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x", "\u03c9": "w", "\u0391": "a", "\u0392": "b",
    "\u0395": "e", "\u0396": "z", "\u0397": "h", "\u0399": "i", "\u039a": "k",
    "\u039c": "m", "\u039d": "n", "\u039f": "o", "\u03a1": "p", "\u03a4": "t",
    "\u03a5": "y", "\u03a7": "x",
    "\u0585": "o", "\u057d": "u", "\u0570": "h", "\u0566": "q",
    "\u0131": "i", "\u0269": "i", "\u0261": "g", "\u1d00": "a", "\u0280": "r",
    "\uff41": "a", "\uff42": "b", "\uff43": "c", "\uff44": "d", "\uff45": "e",
    "\uff46": "f", "\uff47": "g", "\uff48": "h", "\uff49": "i", "\uff4a": "j",
    "\uff4b": "k", "\uff4c": "l", "\uff4d": "m", "\uff4e": "n", "\uff4f": "o",
    "\uff50": "p", "\uff51": "q", "\uff52": "r", "\uff53": "s", "\uff54": "t",
    "\uff55": "u", "\uff56": "v", "\uff57": "w", "\uff58": "x", "\uff59": "y",
    "\uff5a": "z"
  };

  // Digits and punctuation that a reader can mistake for letters. Used only to
  // compare against brand names, never to rewrite the address you are shown.
  var ASCII_LOOKALIKE = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b" };

  var INVISIBLE = /[\u200b-\u200f\u2060\ufeff\u00ad]/g;
  var BIDI = /[\u202a-\u202e\u2066-\u2069]/;

  function scriptProfile(text) {
    var counts = {};
    var points = Array.from(text);
    points.forEach(function (ch) {
      var s = scriptOf(ch.codePointAt(0));
      if (s === "ascii" || s === "mark" || s === "invisible" || s === "bidi") return;
      counts[s] = (counts[s] || 0) + 1;
    });
    return counts;
  }

  function skeleton(text) {
    var out = "";
    Array.from(String(text).normalize("NFKC")).forEach(function (ch) {
      if (INVISIBLE.test(ch)) { INVISIBLE.lastIndex = 0; return; }
      var lower = ch.toLowerCase();
      if (CONFUSABLES[ch]) out += CONFUSABLES[ch];
      else if (CONFUSABLES[lower]) out += CONFUSABLES[lower];
      else out += lower;
    });
    return out;
  }

  function brandSkeleton(text) {
    return skeleton(text).replace(/[0134578]/g, function (d) { return ASCII_LOOKALIKE[d] || d; });
  }

  /* ------------------------------------------------------------------ *
   * Public suffix handling. A deliberately small list with a documented
   * fallback: unknown suffixes are treated as single-label.
   * ------------------------------------------------------------------ */

  var MULTI_SUFFIX = ("co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk " +
    "com.cn net.cn org.cn gov.cn edu.cn ac.cn " +
    "co.jp ne.jp or.jp ac.jp go.jp ed.jp " +
    "com.au net.au org.au edu.au gov.au id.au " +
    "co.nz net.nz org.nz govt.nz ac.nz " +
    "com.br net.br org.br gov.br edu.br " +
    "co.in net.in org.in firm.in gen.in ind.in " +
    "com.sg net.sg org.sg edu.sg gov.sg " +
    "com.hk net.hk org.hk edu.hk gov.hk " +
    "com.tw net.tw org.tw edu.tw gov.tw " +
    "co.kr or.kr ne.kr go.kr ac.kr " +
    "co.za org.za net.za gov.za ac.za " +
    "com.tr net.tr org.tr gov.tr edu.tr " +
    "co.il org.il net.il ac.il gov.il " +
    "com.mx org.mx gob.mx edu.mx " +
    "com.ar org.ar net.ar gob.ar " +
    "co.ae net.ae org.ae gov.ae ac.ae " +
    "com.sa org.sa gov.sa edu.sa " +
    "co.th in.th or.th ac.th go.th " +
    "com.my net.my org.my gov.my edu.my " +
    "com.ph net.ph org.ph gov.ph " +
    "com.vn net.vn org.vn gov.vn edu.vn " +
    "co.id or.id web.id ac.id go.id " +
    "com.pk net.pk org.pk gov.pk edu.pk " +
    "com.ng org.ng gov.ng edu.ng " +
    "com.eg org.eg gov.eg edu.eg " +
    "co.ke or.ke go.ke ac.ke " +
    "com.ua net.ua org.ua gov.ua edu.ua " +
    "com.pl net.pl org.pl gov.pl edu.pl " +
    "com.ru net.ru org.ru msk.ru spb.ru " +
    "co.at or.at ac.at gv.at " +
    "com.es org.es nom.es gob.es edu.es " +
    "com.pt org.pt gov.pt edu.pt " +
    "com.gr net.gr org.gr gov.gr edu.gr " +
    "com.ro org.ro nt.ro " +
    "com.hr org.hr " +
    "com.cy org.cy " +
    "co.jp").split(/\s+/).filter(Boolean);

  var MULTI_SET = {};
  MULTI_SUFFIX.forEach(function (s) { MULTI_SET[s] = true; });

  var COMMON_TLDS = ("com net org io co dev app ai edu gov mil int info biz me us uk de fr jp cn " +
    "ru br in au ca nl se no dk fi pl it es ch at be ie nz sg hk tw kr mx ar za tr il ae sa " +
    "th my ph vn id pk ng eg ke ua cz sk hu bg hr si rs lt lv ee gr pt ro cy eu " +
    "top shop site online store club live xyz click link vip cc tv ws fun icu buzz rest cfd " +
    "sbs ltd group life world today email services support help security cloud host press news " +
    "blog wiki page space website digital agency company center academy finance bank money one " +
    "run works studio design art media video network systems solutions tools zone pro plus").split(/\s+/);
  var COMMON_TLD_SET = {};
  COMMON_TLDS.forEach(function (t) { COMMON_TLD_SET[t] = true; });

  function splitLabels(host) {
    return host.split(".");
  }

  function publicSuffixInfo(host) {
    var labels = splitLabels(host);
    for (var take = 3; take >= 2; take--) {
      if (labels.length <= take) continue;
      var candidate = labels.slice(labels.length - take).join(".");
      if (MULTI_SET[candidate]) {
        return { suffix: candidate, labels: take, known: true, kind: "multi" };
      }
    }
    var last = labels[labels.length - 1];
    return { suffix: last, labels: 1, known: !!COMMON_TLD_SET[last], kind: "single" };
  }

  function registrableDomain(host) {
    if (!host || host.indexOf(".") === -1) return host;
    var info = publicSuffixInfo(host);
    var labels = splitLabels(host);
    if (labels.length <= info.labels) return host;
    return labels.slice(labels.length - info.labels - 1).join(".");
  }

  /* ------------------------------------------------------------------ *
   * Brand list and edit distance.
   * ------------------------------------------------------------------ */

  var BRANDS = ("paypal apple microsoft google amazon facebook instagram whatsapp netflix " +
    "linkedin dropbox adobe zoom steam discord spotify coinbase binance metamask wallet " +
    "outlook office365 icloud gmail yahoo protonmail dhl fedex ups usps royalmail evri " +
    "hsbc barclays natwest lloyds santander revolut monzo chase wellsfargo citibank " +
    "bankofamerica hsbc.co.uk hmrc irs gov.uk aliexpress alibaba taobao jd tmall wechat " +
    "alipay unionpay visa mastercard stripe shopify etsy ebay walmart target costco " +
    "booking airbnb uber lyft doordash deliveroo tiktok snapchat telegram signal " +
    "github gitlab bitbucket npmjs cloudflare akamai okta auth0 lastpass 1password " +
    "bitwarden dashlane nordvpn expressvpn surfshark proton").split(/\s+/);

  function damerau(a, b) {
    var m = a.length, n = b.length;
    if (!m) return n;
    if (!n) return m;
    var d = [];
    for (var i = 0; i <= m; i++) { d[i] = [i]; }
    for (var j = 0; j <= n; j++) { d[0][j] = j; }
    for (i = 1; i <= m; i++) {
      for (j = 1; j <= n; j++) {
        var cost = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
          d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        }
      }
    }
    return d[m][n];
  }

  function bestBrandMatch(label) {
    var skel = brandSkeleton(label);
    var best = null;
    BRANDS.forEach(function (brand) {
      var dist = damerau(skel, brand);
      if (!best || dist < best.distance) best = { brand: brand, distance: dist, skeleton: skel };
    });
    return best;
  }

  /* ------------------------------------------------------------------ *
   * URL parsing with the tricks that matter.
   * ------------------------------------------------------------------ */

  var DOT_VARIANTS = /[\u3002\uff0e\uff61]/g;

  function normalizeInput(raw) {
    var note = [];
    var text = String(raw || "").trim();
    text = text.replace(INVISIBLE, function () { note.push("invisible character"); return ""; });
    if (BIDI.test(text)) note.push("bidirectional override");
    text = text.replace(DOT_VARIANTS, function (ch) {
      note.push("non-ASCII dot " + "U+" + ch.codePointAt(0).toString(16).toUpperCase());
      return ".";
    });
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
      // keep as-is
    } else if (/^\/\//.test(text)) {
      text = "https:" + text;
      note.push("scheme added: https");
    } else {
      text = "https://" + text;
      note.push("scheme assumed: https");
    }
    return { text: text, notes: note };
  }

  function parseLink(raw) {
    var norm = normalizeInput(raw);
    var text = norm.text;
    var notes = norm.notes.slice();
    var facts = {
      input: String(raw || "").trim(),
      normalized: text,
      scheme: null,
      userinfo: null,
      hostAscii: "",
      hostUnicode: "",
      port: null,
      path: "",
      query: "",
      fragment: "",
      hostLabels: [],
      decodedLabels: [],
      registrable: "",
      suffix: "",
      suffixKnown: false,
      isIp: false,
      backslashes: false,
      notes: notes
    };

    if (/\\/.test(text)) {
      facts.backslashes = true;
      notes.push("backslash in link");
      text = text.replace(/\\/g, "/");
    }

    var m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(text);
    if (!m) {
      facts.error = "This does not parse as a link.";
      return facts;
    }
    facts.scheme = m[1].toLowerCase();
    var authority = m[2];
    facts.path = m[3] || "";
    facts.query = m[4] || "";
    facts.fragment = m[5] || "";

    var at = authority.lastIndexOf("@");
    if (at !== -1) {
      facts.userinfo = authority.slice(0, at);
      authority = authority.slice(at + 1);
    }

    var portMatch = /^(.*?):(\d{1,5})$/.exec(authority);
    if (portMatch && authority.lastIndexOf(":") === authority.length - String(portMatch[2]).length - 1) {
      authority = portMatch[1];
      facts.port = parseInt(portMatch[2], 10);
    }

    if (/^\[[0-9a-f:.]+\]$/i.test(authority)) {
      facts.isIp = true;
      facts.hostAscii = authority.replace(/^\[|\]$/g, "");
      facts.hostUnicode = facts.hostAscii;
      facts.registrable = facts.hostUnicode;
      facts.registrableUnicode = facts.hostUnicode;
      facts.hostLabels = [facts.hostUnicode];
      facts.decodedLabels = [facts.hostUnicode];
      return facts;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(authority)) {
      facts.isIp = true;
      facts.hostAscii = authority;
      facts.hostUnicode = authority;
      facts.registrable = authority;
      facts.registrableUnicode = authority;
      facts.hostLabels = authority.split(".");
      facts.decodedLabels = facts.hostLabels.slice();
      return facts;
    }

    if (/%/.test(authority)) notes.push("percent-encoded host");
    var hostAscii = authority.toLowerCase();
    if (hostAscii.endsWith(".")) {
      notes.push("trailing dot");
      hostAscii = hostAscii.slice(0, -1);
    }
    facts.hostAscii = hostAscii;
    facts.hostLabels = hostAscii.split(".");
    facts.decodedLabels = facts.hostLabels.map(function (label) {
      if (label.slice(0, 4) === "xn--") {
        var decoded = decodePunycode(label.slice(4));
        if (decoded) return decoded;
      }
      return label;
    });
    facts.hostUnicode = facts.decodedLabels.join(".");
    facts.registrable = registrableDomain(facts.hostAscii);
    var ps = publicSuffixInfo(facts.hostAscii);
    facts.suffix = ps.suffix;
    facts.suffixKnown = ps.known;
    var regLabels = facts.registrable.split(".");
    facts.registrableUnicode = facts.decodedLabels.slice(facts.decodedLabels.length - regLabels.length).join(".") || facts.registrable;
    return facts;
  }

  /* ------------------------------------------------------------------ *
   * Analysis.
   * ------------------------------------------------------------------ */

  var SEV = { info: 1, low: 2, medium: 3, high: 4 };

  function addFinding(list, id, severity, title, detail) {
    list.push({ id: id, severity: severity, title: title, detail: detail });
  }

  function analyze(raw) {
    var f = parseLink(raw);
    var findings = [];
    if (f.error) {
      return { facts: f, findings: [], verdict: { level: "error", headline: f.error, body: "" }, score: 0 };
    }

    var host = f.hostAscii;
    var labels = f.hostLabels;
    var decoded = f.decodedLabels;
    var skeletonHost = skeleton(decoded.join("."));
    var profile = scriptProfile(decoded.join("."));
    var scripts = Object.keys(profile).filter(function (s) { return s !== "digit"; });

    if (f.scheme === "http") {
      addFinding(findings, "no-tls", "medium", "No encryption",
        "The connection is plain HTTP. Anyone on the path can read or change the page.");
    }

    if (f.userinfo) {
      addFinding(findings, "userinfo", "high", "Text before @ is not the site",
        "Everything before the last @ (" + f.userinfo + ") is a username. The host is " + host + ".");
    }

    if (f.isIp) {
      addFinding(findings, "ip", "medium", "Address instead of a name",
        "The link goes straight to an IP address, so there is no domain to check against a brand.");
    }

    if (f.port && f.port !== 80 && f.port !== 443) {
      addFinding(findings, "port", "low", "Unusual port " + f.port,
        "Browsers hide this in the address bar on some platforms.");
    }

    f.notes.forEach(function (n) {
      if (/invisible|bidi/.test(n)) {
        addFinding(findings, "hidden-chars", "high", "Hidden characters in the link",
          n + " present. The address you copy and the address you see may differ.");
      }
      if (/non-ASCII dot/.test(n)) {
        addFinding(findings, "dot-variant", "medium", "Lookalike dot",
          n + ". It renders as a dot but is a different character, so splits you see are not the labels the browser uses.");
      }
    });

    if (f.backslashes) {
      addFinding(findings, "backslash", "high", "Backslash treated as a slash",
        "Browsers normalise \\ to /, which can turn a path into a host and move the real destination.");
    }

    decoded.forEach(function (label, i) {
      if (labels[i].slice(0, 4) === "xn--") {
        addFinding(findings, "punycode", "high", "Encoded name: " + label,
          "The address bar shows " + labels[i] + ". It decodes to " + label + ".");
      }
    });

    if (scripts.length > 1) {
      addFinding(findings, "mixed-script", "high", "Two writing systems in one name",
        "This name mixes " + scripts.join(" and ") + ". A name that needs two alphabets to spell one word is how homograph attacks work.");
    } else if (scripts.length === 1 && scripts[0] !== "latin") {
      addFinding(findings, "non-latin", "info", "Non-Latin name (" + scripts[0] + ")",
        "Not suspicious by itself. It matters when the name is claiming to be a Latin brand.");
    }

    // Brand comparison: on the registrable name, and on the whole host.
    var sld = f.isIp ? host : labels.length >= 2 ? labels[labels.length - (publicSuffixInfo(host).labels + 1)] : host;
    var sldDecoded = f.isIp ? host : decoded.length >= 2 ? decoded[decoded.length - (publicSuffixInfo(host).labels + 1)] : decoded[decoded.length - 1];
    var match = bestBrandMatch(sldDecoded);
    var psInfo = publicSuffixInfo(host);
    var sldIndex = labels.length - psInfo.labels - 1;
    var brandInSubdomain = null;
    var brandInLabel = null;
    decoded.forEach(function (lab, i) {
      var sk = brandSkeleton(lab);
      BRANDS.forEach(function (b) {
        var hit = sk === b || sk.indexOf(b) !== -1;
        if (!hit) return;
        if (i < sldIndex && !brandInSubdomain) brandInSubdomain = b;
        if (i === sldIndex && lab.toLowerCase() !== b && !brandInLabel) brandInLabel = b;
      });
    });

    var rawLabel = String(sldDecoded || "").toLowerCase();
    var confusableLabel = skeleton(rawLabel);
    var asciiLabel = brandSkeleton(rawLabel);
    var digitsForLetters = asciiLabel !== confusableLabel && match && asciiLabel === match.brand;
    var exactSpelling = rawLabel === (match ? match.brand : "");

    if (digitsForLetters) {
      addFinding(findings, "digit-substitution", "high", "Digits standing in for letters",
        "\"" + rawLabel + "\" reads as \"" + asciiLabel + "\". Nothing in the address bar tells the reader which characters are digits.");
    } else if (exactSpelling) {
      addFinding(findings, "brand-exact", "info", "Name is " + match.brand,
        "The registrable name matches a known brand exactly. That is not proof of anything; it only means the spelling is right.");
    } else if (match && match.distance <= 1 && sldDecoded.length > 4) {
      addFinding(findings, "brand-typo", "high", "One character away from " + match.brand,
        "Read as \"" + match.skeleton + "\", which is " + match.distance + " edit" + (match.distance === 1 ? "" : "s") + " from " + match.brand + ". Typosquats rely on this.");
    } else if (brandInSubdomain) {
      addFinding(findings, "brand-subdomain", "high", "Brand used as a subdomain",
        "The name " + brandInSubdomain + " appears before the registrable domain " + f.registrable + ". Subdomains are chosen by whoever owns that domain.");
    } else if (brandInLabel) {
      addFinding(findings, "brand-in-label", "high", "Brand buried in the name",
        "The registrable name is \"" + sldDecoded + "\", not " + brandInLabel + ". The brand is there to be recognised, not visited.");
    }

    if (skeletonHost !== decoded.join(".")) {
      addFinding(findings, "confusable", "high", "Lookalike letters",
        "Read with lookalikes folded to Latin, the host becomes " + skeletonHost + ".");
    }

    if (!f.isIp && labels.length >= 4) {
      addFinding(findings, "depth", "low", "Deep subdomain nesting",
        labels.length + " labels before the public suffix. Long chains push the real domain out of view on a phone.");
    }

    var hy = (host.match(/-/g) || []).length;
    if (hy >= 2) {
      addFinding(findings, "hyphens", "low", "Hyphenated host",
        hy + " hyphens. Common in " + "brand-impersonation hosts such as paypal-secure-login.");
    }

    if (!f.isIp && !f.suffixKnown) {
      addFinding(findings, "suffix-unknown", "info", "Unrecognised suffix ." + f.suffix,
        "The suffix is not on the built-in list, so the registrable name is a best guess.");
    }

    findings.sort(function (a, b) { return SEV[b.severity] - SEV[a.severity]; });

    var top = findings.filter(function (x) { return x.severity === "high"; });
    var level = top.length ? "high" : findings.some(function (x) { return x.severity === "medium"; }) ? "medium" : "low";

    var headline, body;
    if (top.some(function (x) { return x.id === "userinfo"; })) {
      headline = "This link goes to " + f.registrable + ", not to the name in front of the @.";
      body = "The part a reader trusts is a username. The host the request goes to is " + host + ".";
    } else if (top.some(function (x) { return x.id === "digit-substitution"; })) {
      headline = "Digits are doing a letter's job.";
      body = "Read aloud, \"" + sldDecoded + "\" is " + match.brand + ". Nothing in the address bar marks which characters are numbers.";
    } else if (top.some(function (x) { return ["confusable", "mixed-script", "punycode"].indexOf(x.id) !== -1; })) {
      headline = "This name is not spelled with the letters it looks like.";
      body = "Decoded, the host is " + f.hostUnicode + ". Fold the lookalike letters back to Latin and it reads " + skeletonHost + " - which is the name being borrowed.";
    } else if (top.some(function (x) { return ["brand-typo", "brand-subdomain", "brand-in-label"].indexOf(x.id) !== -1; })) {
      headline = "The brand is there to be read, not to be visited.";
      body = "The registrable domain is " + f.registrable + ".";
    } else if (level === "low") {
      headline = "Nothing in the text is doing anything clever.";
      body = "The host is " + f.hostUnicode + " and the registrable domain is " + f.registrable + ". This is a statement about the link's spelling, not about the site behind it.";
    } else {
      headline = "Read the host, not the headline.";
      body = "The registrable domain is " + f.registrable + ".";
    }

    return {
      facts: f,
      findings: findings,
      verdict: { level: level, headline: headline, body: body },
      skeletonHost: skeletonHost,
      scripts: profile,
      brandMatch: match
    };
  }

  function batch(input) {
    return String(input || "")
      .split(/[\s,]+/)
      .map(function (s) { return s.trim(); })
      .filter(Boolean)
      .map(function (link) {
        var r = analyze(link);
        return {
          input: link,
          host: r.facts.hostUnicode || r.facts.input,
          registrable: r.facts.registrable || "",
          level: r.verdict.level,
          headline: r.verdict.headline
        };
      });
  }

  return {
    analyze: analyze,
    batch: batch,
    parseLink: parseLink,
    decodePunycode: decodePunycode,
    skeleton: skeleton,
    brandSkeleton: brandSkeleton,
    scriptOf: scriptOf,
    scriptProfile: scriptProfile,
    registrableDomain: registrableDomain,
    publicSuffixInfo: publicSuffixInfo,
    damerau: damerau,
    BRANDS: BRANDS
  };
});
