(function () {
  "use strict";
  var L = window.LinkLab;
  var $ = function (id) { return document.getElementById(id); };

  var SAMPLES = [
    { label: "Cyrillic а", value: "https://\u0430pple.com/verify" },
    { label: "@ trick", value: "https://apple.com@login-check.co/session" },
    { label: "Digit 1", value: "https://paypa1.com/" },
    { label: "Subdomain sandwich", value: "https://paypal.com.security-update.evil.co/" },
    { label: "Plain", value: "https://www.wikipedia.org/" }
  ];

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  /* tabs */
  var tabs = [
    { btn: $("tab-one"), pane: $("pane-one") },
    { btn: $("tab-batch"), pane: $("pane-batch") },
    { btn: $("tab-about"), pane: $("pane-about") }
  ];
  tabs.forEach(function (t) {
    t.btn.addEventListener("click", function () {
      tabs.forEach(function (o) {
        var on = o === t;
        o.btn.classList.toggle("is-on", on);
        o.btn.setAttribute("aria-selected", String(on));
        o.pane.classList.toggle("is-on", on);
        o.pane.hidden = !on;
      });
    });
  });

  /* samples */
  var samples = $("samples");
  SAMPLES.forEach(function (s) {
    var b = el("button", "chip", s.label);
    b.type = "button";
    b.title = s.value;
    b.addEventListener("click", function () {
      $("input").value = s.value;
      inspect(s.value);
    });
    samples.appendChild(b);
  });

  /* single */
  $("form").addEventListener("submit", function (e) {
    e.preventDefault();
    inspect($("input").value);
  });

  function inspect(raw) {
    var r = L.analyze(raw);
    var f = r.facts;
    $("result").hidden = false;

    var level = $("level");
    var isClean = r.verdict.level === "low" && !r.findings.some(function (x) {
      return x.severity === "high" || x.severity === "medium";
    });
    level.textContent = isClean ? "CLEAN" : r.verdict.level.toUpperCase();
    level.className = "level " + (isClean ? "clean" : r.verdict.level);
    $("headline").textContent = r.verdict.headline;
    $("body").textContent = r.verdict.body;

    var dest = $("destination");
    dest.innerHTML = "";
    var strong = el("b", null, f.registrableUnicode || f.hostUnicode || "—");
    dest.appendChild(strong);
    if (f.userinfo) {
      dest.appendChild(document.createTextNode("  "));
      var u = el("span", "note", "username: " + f.userinfo);
      dest.appendChild(u);
    }
    var notes = [];
    if (f.hostAscii && f.hostAscii !== f.registrable) notes.push("host " + f.hostAscii);
    if (f.suffix) notes.push("suffix ." + f.suffix + (f.suffixKnown ? "" : " (unlisted)"));
    if (f.port) notes.push("port " + f.port);
    if (f.isIp) notes.push("IP literal");
    $("destnote").textContent = notes.join(" · ");

    var folded = $("folded");
    if (r.skeletonHost && r.skeletonHost !== (f.hostUnicode || "")) {
      folded.hidden = false;
      folded.innerHTML = "";
      folded.appendChild(document.createTextNode("Folded to Latin: "));
      folded.appendChild(el("b", "mono", r.skeletonHost));
    } else {
      folded.hidden = true;
    }

    var glyphs = $("glyphs");
    glyphs.innerHTML = "";
    var hostText = f.hostUnicode || "";
    Array.from(hostText).forEach(function (ch) {
      var cp = ch.codePointAt(0);
      var s = L.scriptOf(cp);
      var cls = s === "cyrillic" || s === "greek" || (s !== "latin" && s !== "ascii" && s !== "digit" && s !== "mark") ? "s-" + (s === "latin" ? "other" : s) : s === "digit" ? "s-digit" : "";
      var sp = el("span", cls, ch);
      sp.title = ch + " U+" + cp.toString(16).toUpperCase().padStart(4, "0") + " · " + s;
      glyphs.appendChild(sp);
    });

    var used = Object.keys(r.scripts || {}).filter(function (k) { return k !== "digit"; });
    $("scriptnote").textContent = used.length ? "scripts in this name: " + used.join(", ") : "all Latin letters and digits";

    var list = $("findings");
    list.innerHTML = "";
    if (!r.findings.length) {
      var li0 = el("li");
      li0.appendChild(el("span", "dot info"));
      var w0 = el("div");
      w0.appendChild(el("b", null, "Nothing unusual in the string"));
      w0.appendChild(el("p", null, "Plain host, plain letters, one registrable domain. This says nothing about the site behind it."));
      li0.appendChild(w0);
      list.appendChild(li0);
    }
    r.findings.forEach(function (fd) {
      var li = el("li");
      li.appendChild(el("span", "dot " + fd.severity));
      var wrap = el("div");
      wrap.appendChild(el("b", null, fd.title));
      wrap.appendChild(el("p", null, fd.detail));
      li.appendChild(wrap);
      list.appendChild(li);
    });

    var ft = $("facts");
    ft.innerHTML = "";
    var rows = [
      ["input", f.input],
      ["normalised", f.normalized],
      ["scheme", f.scheme],
      ["username", f.userinfo || "—"],
      ["host (as typed)", f.hostAscii || "—"],
      ["host (decoded)", f.hostUnicode || "—"],
      ["public suffix", f.suffix || "—"],
      ["registrable", f.registrableUnicode || f.registrable || "—"],
      ["path", f.path || "/"],
      ["query", f.query || "—"],
      ["notes", (f.notes || []).join(", ") || "—"]
    ];
    rows.forEach(function (pair) {
      var tr = el("tr");
      tr.appendChild(el("th", null, pair[0]));
      tr.appendChild(el("td", null, String(pair[1])));
      ft.appendChild(tr);
    });
  }

  /* batch */
  $("btn-batch").addEventListener("click", function () {
    var rows = L.batch($("batch").value);
    var table = $("table");
    var body = table.querySelector("tbody");
    body.innerHTML = "";
    rows.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", null, r.input));
      tr.appendChild(el("td", null, r.host));
      tr.appendChild(el("td", null, r.registrable));
      var td = el("td");
      var pill = el("span", "pill " + r.level, r.level.toUpperCase());
      td.appendChild(pill);
      tr.appendChild(td);
      tr.title = r.headline;
      body.appendChild(tr);
    });
    table.hidden = rows.length === 0;
  });

  /* deep link support: ?u= */
  var params = new URLSearchParams(window.location.search);
  if (params.get("u")) {
    $("input").value = params.get("u");
    inspect(params.get("u"));
  }
  $("build").textContent = "offline parser · no requests";
})();
