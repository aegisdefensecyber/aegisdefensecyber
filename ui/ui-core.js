/* AEGIS redesign prototype: shared UI core.
 *
 * One small, dependency-free library used by every redesigned page:
 *  - a DOM builder (no innerHTML anywhere, so the strict Content-Security-Policy and the
 *    existing "no innerHTML" rule keep holding),
 *  - cached loaders for the real AEGIS data files (global-intelligence/data, threatwatch/data),
 *  - widgets that mount on any element carrying data-w="<name>",
 *  - shell behaviour: universal search, sidebar / theme / density toggles, freshness status,
 *  - an intelligence-record drawer with the universal actions (details, investigate, validate,
 *    advisory, evidence, monitor, share, export).
 *
 * Paths are resolved from <html data-root="…">, the relative path from the page to the site root.
 * Nothing leaves the browser: watchlist additions use the existing "My watchlist" storage key.
 */
(function () {
  "use strict";
  var DOC = document.documentElement;
  var ROOT = DOC.getAttribute("data-root") || "";
  var NS = "http://www.w3.org/2000/svg";
  var AX = window.AX = { root: ROOT };

  /* ---------- DOM ---------- */
  function h(tag, a, kids) {
    var e = document.createElement(tag);
    if (a) for (var k in a) {
      if (!Object.prototype.hasOwnProperty.call(a, k) || a[k] == null || a[k] === false) continue;
      var v = a[k];
      if (k === "cls") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k === "on") for (var ev in v) e.addEventListener(ev, v[ev]);
      else if (k === "style") for (var s in v) e.style.setProperty(s, v[s]);
      else if (k === "data") for (var d in v) e.setAttribute("data-" + d, v[d]);
      else e.setAttribute(k, v === true ? "" : v);
    }
    add(e, kids);
    return e;
  }
  function add(e, kids) {
    if (kids == null) return e;
    if (!Array.isArray(kids)) kids = [kids];
    kids.forEach(function (c) {
      if (c == null || c === false) return;
      if (Array.isArray(c)) add(e, c);
      else e.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    });
    return e;
  }
  function sv(tag, a, kids) {
    var e = document.createElementNS(NS, tag);
    if (a) for (var k in a) {
      if (a[k] == null) continue;
      if (k === "cls") e.setAttribute("class", a[k]);
      else if (k === "text") e.textContent = a[k];
      else if (k === "on") for (var ev in a[k]) e.addEventListener(ev, a[k][ev]);
      else e.setAttribute(k, a[k]);
    }
    (kids || []).forEach(function (c) { if (c) e.appendChild(c); });
    return e;
  }
  function clear(e) { while (e && e.firstChild) e.removeChild(e.firstChild); return e; }
  /* **bold** markers used in AEGIS report text -> <strong> */
  function rich(text) {
    var out = [], parts = String(text || "").split(/\*\*/);
    parts.forEach(function (p, i) { if (p) out.push(i % 2 ? h("strong", { text: p }) : document.createTextNode(p)); });
    return out;
  }
  AX.h = h; AX.sv = sv; AX.clear = clear; AX.rich = rich;
  AX.url = function (p) { return ROOT + p; };

  /* ---------- data ---------- */
  var cache = {};
  function json(p) {
    if (!cache[p]) cache[p] = fetch(ROOT + p, { cache: "no-cache" }).then(function (r) {
      if (!r.ok) throw new Error(p + " → HTTP " + r.status);
      return r.json();
    });
    return cache[p];
  }
  function opt(p, dflt) { return json(p).catch(function () { return dflt === undefined ? null : dflt; }); }
  AX.json = json; AX.opt = opt;

  var D = AX.data = {
    gi: function () {
      return Promise.all([
        opt("global-intelligence/data/active-threats.json", { records: [] }),
        opt("global-intelligence/data/signals.json", { records: [] }),
        opt("global-intelligence/data/executive-summary.json", {}),
        opt("global-intelligence/data/last-updated.json", {})
      ]).then(function (r) {
        return { events: (r[0].records || []).filter(live), signals: (r[1].records || []).filter(live), exec: r[2] || {}, last: r[3] || {}, demo: !!r[0].demo };
      });
    },
    latest: function () { return opt("threatwatch/data/latest.json", {}); },
    status: function () { return opt("threatwatch/data/status.json", {}); },
    cveStatus: function () { return opt("threatwatch/data/cves/status.json", {}); },
    reportState: function () { return opt("threatwatch/data/report-state.json", { editions: {} }); },
    watch: function () { return opt("threatwatch/data/watch/summary.json", { summary: [] }); },
    alerts: function () { return opt("threatwatch/data/watch/alerts.json", { events: [] }); },
    monthly: function () { return opt("threatwatch/data/monthly/index.json", { months: [] }); },
    briefs: function () { return opt("threatwatch/data/briefs/index.json", { editions: [] }); },
    briefings: function () { return opt("threatwatch/data/briefings/index.json", { briefings: [] }); },
    rel: function () { return opt("threatwatch/data/relationships.json", { nodes: [], edges: [] }); },
    world: function () { return json("ui/world.json"); },
    cve: function (id) { return opt("threatwatch/data/cves/" + id.split("-")[1] + "/" + id + ".json"); },
    adv: function () { return opt("threatwatch/data/advisories/sources.json", {}); }
  };
  function live(r) { return r && r.status !== "archived" && r.status !== "resolved" && !r.quarantined; }

  /* Significant vulnerabilities: every CVE prioritized in the last N daily editions, newest first. */
  D.sigCves = function (days) {
    return Promise.all([D.reportState(), D.latest()]).then(function (r) {
      var ed = r[0].editions || {}, keys = Object.keys(ed).sort().reverse().slice(0, days || 7), seen = {}, out = [];
      var latestById = {};
      (r[1].cves || []).forEach(function (c) { latestById[c.cve] = c; });
      keys.forEach(function (k) {
        Object.keys(ed[k]).forEach(function (id) {
          if (seen[id]) return; seen[id] = 1;
          var x = ed[k][id], l = latestById[id];
          out.push({ id: id, label: x.label, edition: k, first: x.firstReported, kev: x.kev, kevDate: x.kevDate, zeroDay: x.zeroDay,
            itw: x.itw || [], poc: x.poc || 0, epss: x.epss, cvss: x.cvss, fix: x.fix, priority: x.priority || "Routine",
            name: l && l.name, why: l && l.rationale });
        });
      });
      var rank = { Emergency: 0, Urgent: 1, Routine: 2, Monitor: 3 };
      out.sort(function (a, b) {
        return (rank[a.priority] - rank[b.priority]) || (b.first || "").localeCompare(a.first || "") || ((b.cvss || 0) - (a.cvss || 0));
      });
      return out;
    });
  };

  /* ---------- formatting ---------- */
  var MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function fmtDate(s) {
    if (!s) return "—";
    var d = new Date(s.length === 10 ? s + "T12:00:00Z" : s);
    if (isNaN(d)) return s;
    return MON[d.getUTCMonth()] + " " + d.getUTCDate() + ", " + d.getUTCFullYear();
  }
  function fmtTime(s) {
    var d = new Date(s); if (isNaN(d)) return "";
    try { return d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/New_York", timeZoneName: "short" }); }
    catch (e) { return d.toISOString().slice(0, 16).replace("T", " ") + " UTC"; }
  }
  function ago(s) {
    var t = new Date(s).getTime(); if (!t) return "";
    var m = Math.round((Date.now() - t) / 60000);
    if (m < 1) return "just now"; if (m < 60) return m + " min ago";
    var hr = Math.round(m / 60); if (hr < 48) return hr + " h ago";
    return Math.round(hr / 24) + " days ago";
  }
  function num(n) { return n == null ? "—" : Number(n).toLocaleString("en-US"); }
  function pct(x) { return x == null ? "—" : (x * 100).toFixed(x < 0.1 ? 1 : 0) + "%"; }
  AX.fmtDate = fmtDate; AX.fmtTime = fmtTime; AX.ago = ago; AX.num = num;

  /* Severity vocabulary shared by every widget: text first, colour second. */
  var LV = {
    CRITICAL: { r: 4, k: "crit", t: "Critical" }, HIGH: { r: 3, k: "high", t: "High" },
    MODERATE: { r: 2, k: "mod", t: "Moderate" }, LOW: { r: 1, k: "low", t: "Low" },
    Emergency: { r: 4, k: "crit", t: "Act now" }, Urgent: { r: 3, k: "high", t: "High priority" },
    Routine: { r: 2, k: "mod", t: "Routine" }, Monitor: { r: 1, k: "low", t: "Monitor" },
    critical: { r: 4, k: "crit", t: "Act now" }, high: { r: 3, k: "high", t: "Review today" },
    medium: { r: 2, k: "mod", t: "Monitoring" }, info: { r: 1, k: "low", t: "Routine" }
  };
  function lv(x) { return LV[x] || { r: 0, k: "unk", t: x || "Unknown" }; }
  function badge(x, text) { var l = lv(x); return h("span", { cls: "ax-badge lv-" + l.k, text: text || l.t }); }
  function chip(text, cls) { return h("span", { cls: "ax-chip" + (cls ? " " + cls : ""), text: text }); }
  AX.lv = lv; AX.badge = badge; AX.chip = chip;

  /* ---------- links ---------- */
  var CVE_RE = /^CVE-\d{4}-\d{4,7}$/i, GI_RE = /^GI-\d{4}-\d{3,5}$/i, T_RE = /^T\d{4}(\.\d{3})?$/i;
  var L = AX.link = {
    validate: function (c) { return ROOT + "threatwatch/validate.html?cve=" + encodeURIComponent(c); },
    investigate: function (c, from) { return ROOT + "threatwatch/map.html?investigate=" + encodeURIComponent(c) + "&from=" + (from || "home"); },
    assessment: function (id) { return ROOT + "global-intelligence/assessment.html?id=" + encodeURIComponent(id); },
    map: function (q) { return ROOT + "threatwatch/map.html" + (q ? "?q=" + encodeURIComponent(q) : ""); },
    advisories: function (q) { return ROOT + "threatwatch/advisories.html" + (q ? "?q=" + encodeURIComponent(q) : ""); },
    brief: function () { return ROOT + "threatwatch/index.html"; }
  };
  AX.route = function (q) {
    q = String(q || "").trim();
    if (!q) return null;
    if (CVE_RE.test(q)) return L.validate(q.toUpperCase());
    if (GI_RE.test(q)) return L.assessment(q.toUpperCase());
    if (T_RE.test(q) || /^(apt|fin|ta|unc)\s?\d+|typhoon|blizzard|sandstorm|lazarus|kimsuky|turla|sandworm|scattered|volt|salt/i.test(q)) return L.map(q);
    return L.advisories(q);
  };

  /* ---------- watchlist (shared with the Alerts page's "My watchlist") ---------- */
  var WKEY = "aegis-my-watchlist-v1";
  function myList() { try { var r = JSON.parse(localStorage.getItem(WKEY) || "null"); if (r && Array.isArray(r.areas)) return { areas: r.areas, terms: r.terms || [] }; } catch (e) { } return { areas: [], terms: [] }; }
  AX.watching = function (t) { return myList().terms.indexOf(t) >= 0; };
  AX.monitor = function (t) {
    var m = myList(); t = String(t).slice(0, 60);
    var i = m.terms.indexOf(t);
    if (i >= 0) m.terms.splice(i, 1); else if (m.terms.length < 40) m.terms.push(t);
    try { localStorage.setItem(WKEY, JSON.stringify(m)); } catch (e) { }
    return i < 0;
  };

  /* ---------- small chart helpers ---------- */
  function bars(values, labels, o) {
    o = o || {};
    var W = o.w || 320, H = o.h || 90, n = values.length, max = Math.max.apply(null, values.concat([1])), gap = 4, bw = (W - gap * (n - 1)) / n;
    var s = sv("svg", { viewBox: "0 0 " + W + " " + (H + 18), cls: "ax-bars", role: o.onClick ? "group" : "img", "aria-label": o.label || "Bar chart" });
    values.forEach(function (v, i) {
      var bh = Math.max(2, (v / max) * (H - 14)), x = i * (bw + gap);
      var hi = o.active != null && o.active >= 0 ? i === o.active : (i === n - 1 && o.hiLast);
      var r = sv("rect", { x: x, y: H - bh, width: bw, height: bh, rx: 2, cls: (hi ? "hi" : "") + (o.onClick ? " click" : "") });
      r.appendChild(sv("title", { text: (labels ? labels[i] + ": " : "") + v + (o.onClick ? " · select to show" : "") }));
      if (o.onClick) {
        /* a full-height hit area so short bars are easy to click */
        var hit = sv("rect", { x: x, y: 0, width: bw, height: H + 18, cls: "hit", tabindex: "0", role: "button", "aria-label": (labels ? labels[i] + ": " : "") + v, "aria-pressed": String(!!hi) });
        hit.addEventListener("click", function () { o.onClick(i); });
        hit.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); o.onClick(i); } });
        s.appendChild(r); s.appendChild(hit);
      } else s.appendChild(r);
      if (o.values !== false) s.appendChild(sv("text", { x: x + bw / 2, y: H - bh - 4, "text-anchor": "middle", cls: "v", text: String(v) }));
      if (labels && (n <= 14 || i % 2 === 0)) s.appendChild(sv("text", { x: x + bw / 2, y: H + 14, "text-anchor": "middle", cls: "l", text: labels[i] }));
    });
    return s;
  }
  function meter(v, max, cls) {
    var n = 18, on = Math.round((v / (max || 1)) * n), m = h("span", { cls: "ax-meter " + (cls || ""), "aria-hidden": "true" });
    for (var i = 0; i < n; i++) m.appendChild(h("i", { cls: i < on ? "on" : "" }));
    return m;
  }
  AX.bars = bars; AX.meter = meter;

  /* ---------- widgets ---------- */
  var W = AX.widgets = {};
  function head(el, title, sub, more) {
    if (el.getAttribute("data-head") === "none") return;
    var hd = h("div", { cls: "ax-w-head" }, [h("h2", { cls: "ax-w-title", text: el.getAttribute("data-title") || title })]);
    if (more) hd.appendChild(h("a", { cls: "ax-w-more", href: more[1], text: more[0] }));
    el.appendChild(hd);
    if (sub && el.getAttribute("data-sub") !== "none") el.appendChild(h("p", { cls: "ax-w-sub", text: sub }));
  }
  function limit(el, d) { var n = parseInt(el.getAttribute("data-limit"), 10); return n > 0 ? n : d; }

  /* KPI tiles */
  W.kpis = function (el) {
    return Promise.all([D.gi(), D.latest(), D.cveStatus(), D.watch(), D.alerts()]).then(function (r) {
      var gi = r[0], lt = r[1], cs = r[2], ws = r[3], al = r[4];
      var c = (gi.exec && gi.exec.counts) || {}, ex = (lt.executive && lt.executive.counts) || {}, sig = (cs.significance && cs.significance.tiers) || {};
      var red = (ws.summary || []).filter(function (x) { return x.status === "red"; }).length;
      var crit24 = (al.events || []).filter(function (e) { return e.level === "critical" && Date.now() - new Date(e.ts) < 7 * 864e5; }).length;
      var tiles = [
        { k: "Active global events", v: c.active, s: (c.critical || 0) + " critical · " + (c.high || 0) + " high", lv: c.critical ? "crit" : "high", href: ROOT + "global-intelligence/index.html" },
        { k: "Countries affected", v: c.countries, s: (c.updated_24h || 0) + " events updated in 24 h", lv: "info", href: ROOT + "global-intelligence/index.html" },
        { k: "Act-now vulnerabilities", v: ex.emergency, s: (ex.kevAdded || 0) + " new KEV in today's edition", lv: ex.emergency ? "crit" : "ok", href: ROOT + "threatwatch/index.html" },
        { k: "Critical significance CVEs", v: sig.Critical, s: num(cs.significance && cs.significance.tracked) + " tracked of " + num(cs.counts && cs.counts.total), lv: "high", href: ROOT + "threatwatch/validate.html" },
        { k: "Exploited in the wild", v: cs.counts && cs.counts.inTheWild, s: num(cs.counts && cs.counts.kev) + " in CISA KEV · " + num(cs.counts && cs.counts.zeroDay) + " zero-days", lv: "high", href: ROOT + "threatwatch/validate.html" },
        { k: "Technology areas: act now", v: red, s: "of " + (ws.summary || []).length + " watched areas · " + crit24 + " critical alerts (7 d)", lv: red ? "crit" : "ok", href: ROOT + "threatwatch/alerts.html" }
      ];
      var only = el.getAttribute("data-only");
      if (only) tiles = only.split(",").map(function (i) { return tiles[+i]; });
      head(el, "Key intelligence metrics", null);
      var g = h("div", { cls: "ax-kpis" });
      tiles.forEach(function (t) {
        g.appendChild(h("a", { cls: "ax-kpi lv-" + t.lv, href: t.href }, [
          h("span", { cls: "ax-kpi-k", text: t.k }), h("span", { cls: "ax-kpi-v", text: num(t.v) }), h("span", { cls: "ax-kpi-s", text: t.s })
        ]));
      });
      el.appendChild(g);
    });
  };

  /* Executive intelligence summary: global + cyber in plain language */
  W.exec = function (el) {
    return Promise.all([D.gi(), D.latest()]).then(function (r) {
      var gi = r[0], lt = r[1];
      head(el, "Executive intelligence summary", "What happened, what needs attention, and what defenders should do next.");
      var paras = String((gi.exec && gi.exec.summary) || "").split(/\n\n+/).filter(Boolean);
      var body = h("div", { cls: "ax-exec" });
      if (paras[0]) body.appendChild(h("p", { cls: "ax-lede" }, rich(paras[0])));
      if (paras[1]) body.appendChild(h("p", null, rich(paras[1])));
      var sec = (lt.report && lt.report.sections || [])[0];
      var cyber = sec && sec.blocks && sec.blocks.filter(function (b) { return b.type === "p"; })[0];
      if (cyber) body.appendChild(h("p", null, [h("strong", { text: "Cyber: " })].concat(rich(cyber.text))));
      var acts = sec && sec.blocks && sec.blocks.filter(function (b) { return b.type === "p" && /Top five actions/.test(b.text); })[0];
      if (acts && el.getAttribute("data-actions") !== "no") body.appendChild(h("p", { cls: "ax-actions-p" }, rich(acts.text)));
      el.appendChild(body);
      el.appendChild(h("p", { cls: "ax-w-foot" }, [
        h("a", { href: ROOT + "threatwatch/index.html", text: "Read today's Daily Brief" }), " · ",
        h("a", { href: ROOT + "global-intelligence/index.html", text: "Global threat picture" }), " · ",
        h("span", { cls: "muted", text: "Reporting date " + fmtDate(gi.last.reporting_date || lt.edition) })
      ]));
    });
  };

  /* World risk map (Global Composite Risk style) built from published AEGIS assessments */
  var ALIAS = { "United States": "United States of America", "Democratic Republic of the Congo": "Dem. Rep. Congo", "DR Congo": "Dem. Rep. Congo",
    "Turkiye": "Turkey", "Türkiye": "Turkey", "Western Sahara": "W. Sahara", "South Sudan": "S. Sudan", "Central African Republic": "Central African Rep.",
    "Bosnia and Herzegovina": "Bosnia and Herz.", "Czech Republic": "Czechia", "Ivory Coast": "Côte d'Ivoire", "North Macedonia": "Macedonia",
    "Dominican Republic": "Dominican Rep.", "Equatorial Guinea": "Eq. Guinea", "Eswatini": "eSwatini", "Palestinian Territories": "Palestine", "Gaza": "Palestine", "West Bank": "Palestine",
    "Republic of the Congo": "Congo", "UK": "United Kingdom", "USA": "United States of America", "US": "United States of America" };
  var CATS = ["All", "Military", "Geopolitical", "Cybersecurity", "Critical Infrastructure", "Humanitarian", "AI", "Environmental"];
  W.riskmap = function (el) {
    return Promise.all([D.gi(), D.world()]).then(function (r) {
      var gi = r[0], wd = r[1], cat = "All", sel = null;
      var all = gi.events.concat(gi.signals);
      head(el, "Global threat map", "Countries shaded by the highest priority among active AEGIS assessments that name them. Event counts measure published assessments, not a country's overall risk.", ["Full global picture →", ROOT + "global-intelligence/index.html"]);
      var tabs = h("div", { cls: "ax-tabs", role: "tablist", "aria-label": "Risk category" });
      var wrap = h("div", { cls: "ax-map-grid" });
      var mapBox = h("div", { cls: "ax-map-box" });
      var side = h("div", { cls: "ax-map-side" });
      var detail = h("div", { cls: "ax-map-detail", "aria-live": "polite" });
      wrap.appendChild(mapBox); wrap.appendChild(side);
      el.appendChild(tabs); el.appendChild(wrap); el.appendChild(detail);
      CATS.forEach(function (c) {
        var b = h("button", { type: "button", role: "tab", cls: "ax-tab", "aria-selected": c === cat ? "true" : "false", text: c,
          on: { click: function () { cat = c; sel = null; tabs.querySelectorAll(".ax-tab").forEach(function (t) { t.setAttribute("aria-selected", t.textContent === c ? "true" : "false"); }); draw(); } } });
        tabs.appendChild(b);
      });
      function score() {
        var m = {};
        all.forEach(function (e) {
          if (cat !== "All" && e.primary_category !== cat && (e.secondary_categories || []).indexOf(cat) < 0) return;
          (e.countries || []).forEach(function (cn) {
            var k = ALIAS[cn] || cn, l = lv(e.priority).r;
            if (!m[k]) m[k] = { name: cn, max: 0, n: 0, ev: [] };
            m[k].max = Math.max(m[k].max, l); m[k].n++; m[k].ev.push(e);
          });
        });
        return m;
      }
      var KEYS = { 4: "crit", 3: "high", 2: "mod", 1: "low" };
      function draw() {
        var m = score();
        clear(mapBox);
        var s = sv("svg", { viewBox: "0 0 " + wd.w + " " + wd.h, cls: "ax-world", role: "group", "aria-label": "World map of active assessments (" + cat + ")" });
        var dots = [];
        wd.countries.forEach(function (c) {
          var x = m[c.n], cls = "cty" + (x ? " lv-" + KEYS[x.max] : "") + (sel === c.n ? " sel" : "");
          if (c.d) {
            var p = sv("path", { d: c.d, cls: cls, tabindex: x ? "0" : null, role: x ? "button" : null, "aria-label": x ? c.n + ": " + x.n + " assessment(s), highest " + lv(["", "LOW", "MODERATE", "HIGH", "CRITICAL"][x.max]).t : null });
            p.appendChild(sv("title", { text: c.n + (x ? " — " + x.n + " active assessment(s)" : "") }));
            if (x) { p.addEventListener("click", function () { pick(c.n); }); p.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(c.n); } }); }
            s.appendChild(p);
          }
          if (x && c.t) dots.push([c, x]);
        });
        dots.forEach(function (d) {
          var g = sv("circle", { cx: d[0].c[0], cy: d[0].c[1], r: 5, cls: "dot lv-" + KEYS[d[1].max], tabindex: "0", role: "button", "aria-label": d[0].n });
          g.appendChild(sv("title", { text: d[0].n + " — " + d[1].n + " active assessment(s)" }));
          g.addEventListener("click", function () { pick(d[0].n); });
          s.appendChild(g);
        });
        mapBox.appendChild(s);
        mapBox.appendChild(h("div", { cls: "ax-scale" }, [h("span", { cls: "muted", text: "Highest priority:" }), chip("Low", "lv-low"), chip("Moderate", "lv-mod"), chip("High", "lv-high"), chip("Critical", "lv-crit"), chip("No active assessment", "lv-none")]));
        // side lists
        clear(side);
        var arr = Object.keys(m).map(function (k) { return { k: k, x: m[k] }; }).sort(function (a, b) { return (b.x.max - a.x.max) || (b.x.n - a.x.n); });
        var maxN = Math.max.apply(null, arr.map(function (a) { return a.x.n; }).concat([1]));
        var top = h("div", { cls: "ax-side-card" }, [h("h3", { text: "Highest-priority countries" })]);
        var ul = h("ul", { cls: "ax-clist" });
        arr.slice(0, limit(el, 7)).forEach(function (a) {
          ul.appendChild(h("li", null, h("button", { type: "button", cls: "ax-crow", on: { click: function () { pick(a.k); } } }, [
            h("span", { cls: "ax-cname", text: a.x.name }), h("span", { cls: "ax-cnum", text: String(a.x.n) }), meter(a.x.n, maxN, "lv-" + KEYS[a.x.max]),
            h("span", { cls: "ax-cbadge" }, badge(["", "LOW", "MODERATE", "HIGH", "CRITICAL"][a.x.max]))
          ])));
        });
        top.appendChild(ul);
        side.appendChild(top);
        var reg = (gi.exec.distribution && gi.exec.distribution.region) || {};
        var rmax = Math.max.apply(null, Object.keys(reg).map(function (k) { return reg[k]; }).concat([1]));
        var rc = h("div", { cls: "ax-side-card" }, [h("h3", { text: "Active events by region" })]);
        var rl = h("ul", { cls: "ax-rlist" });
        Object.keys(reg).sort(function (a, b) { return reg[b] - reg[a]; }).forEach(function (k) {
          rl.appendChild(h("li", null, [h("span", { text: k }), h("span", { cls: "ax-rbar" }, h("i", { style: { width: (reg[k] / rmax * 100).toFixed(0) + "%" } })), h("b", { text: String(reg[k]) })]));
        });
        rc.appendChild(rl);
        side.appendChild(rc);
        showDetail(m);
      }
      function pick(k) { sel = sel === k ? null : k; draw(); detail.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
      function showDetail(m) {
        clear(detail);
        if (!sel || !m[sel]) return;
        var x = m[sel];
        detail.appendChild(h("div", { cls: "ax-w-head" }, [h("h3", { text: x.name + ": " + x.n + " active assessment(s)" }),
          h("button", { type: "button", cls: "ax-btn ghost", text: "Close", on: { click: function () { sel = null; draw(); } } })]));
        var l = h("div", { cls: "ax-evlist" });
        x.ev.sort(function (a, b) { return lv(b.priority).r - lv(a.priority).r; }).forEach(function (e) { l.appendChild(eventRow(e)); });
        detail.appendChild(l);
      }
      draw();
    });
  };

  function eventRow(e, big) {
    return h("article", { cls: "ax-ev" + (big ? " big" : "") }, [
      h("div", { cls: "ax-ev-meta" }, [badge(e.priority), chip(e.evidence_status, "ev"), chip(e.primary_category), h("span", { cls: "muted", text: (e.regions || []).join(", ") + " · " + fmtDate(e.last_substantive_update || e.event_date) }), e.trend ? chip(e.trend, "trend") : null]),
      h("h3", { cls: "ax-ev-title" }, h("a", { href: L.assessment(e.id), text: e.title, data: { rec: "event", id: e.id } })),
      big !== "short" ? h("p", { cls: "ax-ev-why" }, [h("strong", { text: "Why it matters: " }), e.priority_rationale ? e.priority_rationale.replace(/^[A-Z]+:\s*/, "") : e.summary]) : null,
      h("div", { cls: "ax-ev-acts" }, [
        h("a", { cls: "ax-act", href: L.assessment(e.id), text: "View assessment" }),
        recBtn("event", e.id, "Details"),
        monBtn(e.id),
        (e.threatwatch_cves || []).slice(0, 2).map(function (c) { return h("a", { cls: "ax-act", href: L.investigate(c, "home"), text: "Investigate " + c }); })
      ])
    ]);
  }
  AX.eventRow = eventRow;

  function recBtn(type, id, label) {
    if (!document.body.hasAttribute("data-drawer")) return null;
    return h("button", { type: "button", cls: "ax-act", text: label || "Details", on: { click: function () { AX.openRecord(type, id); } } });
  }
  function monBtn(term) {
    var b = h("button", { type: "button", cls: "ax-act mon", "aria-pressed": AX.watching(term) ? "true" : "false", text: AX.watching(term) ? "Monitoring" : "Monitor" });
    b.addEventListener("click", function () { var on = AX.monitor(term); b.setAttribute("aria-pressed", on ? "true" : "false"); b.textContent = on ? "Monitoring" : "Monitor"; });
    b.title = "Add to My watchlist (saved in this browser only)";
    return b;
  }
  AX.monBtn = monBtn; AX.recBtn = recBtn;

  /* Top priority developments (global) */
  W.priority = function (el) {
    return D.gi().then(function (gi) {
      head(el, "Priority developments", "Highest-priority active assessments, most recently updated first.", ["All events →", ROOT + "global-intelligence/index.html"]);
      var evs = gi.events.slice().sort(function (a, b) { return (lv(b.priority).r - lv(a.priority).r) || String(b.last_substantive_update).localeCompare(String(a.last_substantive_update)); });
      var l = h("div", { cls: "ax-evlist" });
      evs.slice(0, limit(el, 5)).forEach(function (e, i) { l.appendChild(eventRow(e, el.getAttribute("data-style") || (i === 0 ? true : false))); });
      el.appendChild(l);
    });
  };

  /* Lead story (portal) */
  W.lead = function (el) {
    return D.gi().then(function (gi) {
      var e = gi.events.slice().sort(function (a, b) { return (lv(b.priority).r - lv(a.priority).r) || String(b.last_substantive_update).localeCompare(String(a.last_substantive_update)); })[0];
      if (!e) return;
      el.appendChild(h("div", { cls: "ax-lead-meta" }, [badge(e.priority, lv(e.priority).t + " priority"), chip(e.evidence_status, "ev"), chip(e.primary_category), h("span", { text: (e.location || (e.countries || []).join(", ")) })]));
      el.appendChild(h("h2", { cls: "ax-lead-title" }, h("a", { href: L.assessment(e.id), text: e.title })));
      el.appendChild(h("p", { cls: "ax-lead-sum", text: e.summary }));
      var facts = (e.confirmed_facts || []).slice(0, 3);
      if (facts.length) el.appendChild(h("ul", { cls: "ax-lead-facts" }, facts.map(function (f) { return h("li", { text: f.text }); })));
      el.appendChild(h("div", { cls: "ax-lead-grid" }, [
        h("div", null, [h("h3", { text: "Impact" }), h("p", { text: e.impact_assessment || "Not established." })]),
        h("div", null, [h("h3", { text: "What to watch" }), h("ul", null, (e.reassessment_triggers || []).slice(0, 3).map(function (t) { return h("li", { text: t }); }))])
      ]));
      el.appendChild(h("p", { cls: "ax-lead-foot" }, [h("a", { cls: "ax-btn", href: L.assessment(e.id), text: "Read the full assessment" }), " ",
        h("span", { cls: "muted", text: (e.sources || []).length + " cited sources · updated " + fmtDate(e.last_substantive_update) })]));
    });
  };

  /* Significant vulnerabilities */
  W.cves = function (el) {
    return D.sigCves(parseInt(el.getAttribute("data-days"), 10) || 7).then(function (list) {
      head(el, "Significant vulnerabilities", "Newly prioritized CVEs from the last seven daily editions. AEGIS significance is shown with CVSS (technical severity) and EPSS (exploitation probability) kept separate.", ["Vulnerability Validation →", ROOT + "threatwatch/validate.html"]);
      var flt = el.getAttribute("data-filter");
      if (flt) list = list.filter(function (c) { return flt.split(",").indexOf(c.priority) >= 0; });
      var tbl = h("table", { cls: "ax-tbl" }, [h("thead", null, h("tr", null, ["CVE", "Product", "AEGIS significance", "CVSS", "EPSS", "Exploitation", "Actions"].map(function (t) { return h("th", { scope: "col", text: t }); })))]);
      var tb = h("tbody");
      list.slice(0, limit(el, 8)).forEach(function (c) {
        var ex = c.kev ? "Confirmed (CISA KEV)" : c.itw.length ? "Reported in the wild" : c.poc ? "Public PoC (" + c.poc + ")" : "Not confirmed";
        tb.appendChild(h("tr", null, [
          h("td", { cls: "mono" }, h("a", { href: L.validate(c.id), text: c.id, data: { rec: "cve", id: c.id } })),
          h("td", null, [h("span", { text: c.label }), h("span", { cls: "ax-sub", text: "First reported " + fmtDate(c.first) })]),
          h("td", null, badge(c.priority)),
          h("td", { cls: "mono" }, c.cvss != null ? String(c.cvss) : "—"),
          h("td", { cls: "mono" }, pct(c.epss)),
          h("td", null, h("span", { cls: "ax-ex " + (c.kev ? "lv-crit" : c.itw.length ? "lv-high" : c.poc ? "lv-mod" : "lv-unk"), text: ex })),
          h("td", { cls: "ax-row-acts" }, [recBtn("cve", c.id, "Details"), h("a", { cls: "ax-act", href: L.investigate(c.id, "home"), text: "Investigate" }), h("a", { cls: "ax-act", href: L.validate(c.id), text: "Validate" })])
        ]));
      });
      tbl.appendChild(tb);
      el.appendChild(h("div", { cls: "ax-tbl-wrap" }, tbl));
    });
  };

  /* Compact CVE cards (command center queue) */
  W.queue = function (el) {
    return D.sigCves(7).then(function (list) {
      head(el, "Analyst action queue", "Act-now and high-priority CVEs, ranked by AEGIS significance.", ["Validate →", ROOT + "threatwatch/validate.html"]);
      var l = h("ol", { cls: "ax-queue" });
      list.filter(function (c) { return c.priority === "Emergency" || c.priority === "Urgent"; }).slice(0, limit(el, 8)).forEach(function (c, i) {
        l.appendChild(h("li", { cls: "lv-" + lv(c.priority).k }, [
          h("span", { cls: "ax-q-n", text: String(i + 1) }),
          h("div", { cls: "ax-q-b" }, [
            h("div", null, [h("a", { cls: "mono", href: L.validate(c.id), text: c.id, data: { rec: "cve", id: c.id } }), " ", badge(c.priority)]),
            h("div", { cls: "ax-q-t", text: c.label + (c.cvss != null ? " · CVSS " + c.cvss : "") + (c.kev ? " · KEV" : "") + (c.poc ? " · PoC" : "") }),
            h("div", { cls: "ax-ev-acts" }, [recBtn("cve", c.id, "Details"), h("a", { cls: "ax-act", href: L.investigate(c.id, "home"), text: "Investigate" })])
          ])
        ]));
      });
      el.appendChild(l);
    });
  };

  /* Technology watch status */
  var WST = { red: ["Act now", "crit"], amber: ["Review today", "high"], watch: ["Routine", "mod"], green: ["No significant change", "ok"] };
  W.tech = function (el) {
    return D.watch().then(function (ws) {
      head(el, "Technology watch: last 24 hours", "Every area AEGIS watches. Act now = confirmed exploitation or a CISA KEV addition.", ["Alerts →", ROOT + "threatwatch/alerts.html"]);
      var order = { red: 0, amber: 1, watch: 2, green: 3 };
      var g = h("div", { cls: "ax-tech" });
      var arr = (ws.summary || []).slice().sort(function (a, b) { return order[a.status] - order[b.status]; });
      if (el.getAttribute("data-compact") === "yes") arr = arr.filter(function (x) { return x.status === "red" || x.status === "amber"; });
      arr.slice(0, limit(el, 40)).forEach(function (x) {
        var st = WST[x.status] || WST.green;
        g.appendChild(h("a", { cls: "ax-techi lv-" + st[1], href: ROOT + "threatwatch/alerts.html#al-events", title: x.headline || st[0] }, [
          h("span", { cls: "ax-techn", text: x.name }), h("span", { cls: "ax-techs", text: st[0] }),
          x.headline ? h("span", { cls: "ax-techh", text: x.headline }) : null
        ]));
      });
      el.appendChild(g);
    });
  };

  /* Prioritized alert feed: what changed, why it matters, what to do */
  W.alertfeed = function (el) {
    return D.alerts().then(function (al) {
      var days = parseInt(el.getAttribute("data-days"), 10) || 7, cut = Date.now() - days * 864e5;
      var evs = (al.events || []).filter(function (e) { return new Date(e.ts).getTime() >= cut; });
      head(el, "Prioritized intelligence feed", "Last " + days + " days of watchlist alerts, grouped by what you should do. What changed, why it matters, and what to do.");
      var groups = [["critical", "Act now", "Immediate action or investigation"], ["high", "Review today", "Important new developments"], ["medium", "Monitoring", "Relevant changes without immediate urgency"]];
      groups.forEach(function (g, gi) {
        var seenT = {}, items = evs.filter(function (e) { if (e.level !== g[0] || seenT[e.title]) return false; seenT[e.title] = 1; return true; });
        var cap = limit(el, gi === 0 ? 12 : 8);
        var det = h("details", { cls: "ax-fgroup lv-" + lv(g[0]).k, open: gi < 2 ? true : null });
        det.appendChild(h("summary", null, [h("span", { cls: "ax-fg-t", text: g[1] }), h("span", { cls: "ax-fg-n", text: String(items.length) }), h("span", { cls: "muted", text: g[2] })]));
        var ol = h("ol", { cls: "ax-feed" });
        items.slice(0, cap).forEach(function (e) {
          ol.appendChild(h("li", null, [
            h("div", { cls: "ax-feed-m" }, [chip(e.watchName || e.watch), h("span", { cls: "muted", text: ago(e.ts) })]),
            h("p", { cls: "ax-feed-t", text: e.title }),
            e.detail ? h("p", { cls: "ax-feed-d" }, [h("strong", { text: "What changed: " }), e.detail]) : null,
            e.plain ? h("p", { cls: "ax-feed-d" }, [h("strong", { text: "What to do: " }), e.plain]) : null,
            h("div", { cls: "ax-ev-acts" }, (e.cves || []).slice(0, 3).map(function (c) {
              return [recBtn("cve", c, c), h("a", { cls: "ax-act", href: L.investigate(c, "alerts"), text: "Investigate " + c })];
            }))
          ]));
        });
        if (items.length > cap) ol.appendChild(h("li", { cls: "more" }, h("a", { href: ROOT + "threatwatch/alerts.html#al-events", text: "See all " + items.length + " in the full alert list ↓" })));
        det.appendChild(ol);
        el.appendChild(det);
      });
    });
  };

  /* Ticker of latest critical changes */
  W.ticker = function (el) {
    return D.alerts().then(function (al) {
      var evs = (al.events || []).filter(function (e) { return e.level === "critical"; }).slice(0, 12);
      var track = h("div", { cls: "ax-ticker-in" });
      evs.concat(evs).forEach(function (e) { track.appendChild(h("span", null, [h("b", { text: (e.watchName || "").split(/[,&]/)[0] }), " " + e.title])); });
      el.appendChild(h("span", { cls: "ax-ticker-l", text: "Latest critical" }));
      el.appendChild(h("div", { cls: "ax-ticker-w", "aria-hidden": "true" }, track));
    });
  };

  /* Briefings */
  W.briefings = function (el) {
    return D.briefings().then(function (b) {
      head(el, "Threat intelligence briefings", "AI-drafted updates published after automated quality checks.", ["All briefings →", ROOT + "threatwatch/alerts.html#br-title"]);
      var l = h("ul", { cls: "ax-blist" });
      (b.briefings || []).slice(0, limit(el, 4)).forEach(function (x) {
        l.appendChild(h("li", null, [h("div", { cls: "ax-ev-meta" }, [badge(x.priority === "EMERGENCY" ? "Emergency" : x.priority === "HIGH" ? "Urgent" : "Routine", x.priority), h("span", { cls: "muted", text: fmtDate(x.date) + " · " + x.watch.replace(/-/g, " ") })]),
          h("a", { href: ROOT + "threatwatch/alerts.html#br-title", text: x.title }), h("p", { cls: "ax-sub2", text: x.headline })]));
      });
      el.appendChild(l);
    });
  };

  /* KEV trend */
  W.trend = function (el) {
    return Promise.all([D.monthly(), D.briefs()]).then(function (r) {
      head(el, "Exploitation trend", "CISA KEV additions per month and per daily edition. Catalog counts, not a count of total incidents.", ["Monthly summary →", ROOT + "threatwatch/monthly.html"]);
      var ms = (r[0].months || []).slice().reverse();
      var g = h("div", { cls: "ax-trend" });
      g.appendChild(h("figure", null, [bars(ms.map(function (m) { return m.kevAdded; }), ms.map(function (m) { return MON[+m.month.slice(5) - 1] + (m.complete ? "" : "*"); }), { label: "KEV additions per month", hiLast: true }), h("figcaption", { text: "KEV additions by month (* month in progress)" })]));
      var ds = (r[1].editions || []).slice(0, 13).reverse();
      g.appendChild(h("figure", null, [bars(ds.map(function (d) { return d.kevAdded; }), ds.map(function (d) { return d.edition.slice(8); }), { label: "KEV additions per daily edition", hiLast: true }), h("figcaption", { text: "KEV additions by daily edition (day of month)" })]));
      el.appendChild(g);
    });
  };

  /* Threat actor activity (MITRE ATT&CK relationships) */
  W.actors = function (el) {
    return D.rel().then(function (rel) {
      head(el, "Threat actor activity", "Groups with ATT&CK-cited links to campaigns, exploited CVEs, techniques and targeted industries.", ["Threat Map →", ROOT + "threatwatch/map.html"]);
      var byId = {}, out = {};
      rel.nodes.forEach(function (n) { byId[n.id] = n; out[n.id] = []; });
      rel.edges.forEach(function (e) { if (out[e.source]) out[e.source].push(e.target); });
      function of(ids, type) { return ids.filter(function (x) { return byId[x] && byId[x].type === type; }); }
      var stats = rel.nodes.filter(function (n) { return n.type === "actor"; }).map(function (a) {
        var camps = of(out[a.id], "campaign"), seen = {}, s = { a: a, campaign: camps.length, cve: 0, technique: 0, industry: 0 };
        [a.id].concat(camps).forEach(function (src) {
          out[src].forEach(function (t) { var ty = byId[t] && byId[t].type; if (ty && ty !== "campaign" && !seen[t]) { seen[t] = 1; s[ty] = (s[ty] || 0) + 1; } });
        });
        return s;
      }).sort(function (x, y) { return (y.cve * 3 + y.campaign + y.technique) - (x.cve * 3 + x.campaign + x.technique); });
      var l = h("ul", { cls: "ax-actors" });
      stats.slice(0, limit(el, 6)).forEach(function (s) {
        var plural = function (n, w) { return n + " " + w + (n === 1 ? "" : "s"); };
        l.appendChild(h("li", null, [
          h("a", { cls: "ax-actor-n", href: L.map(s.a.label), text: s.a.label }),
          h("span", { cls: "ax-sub", text: (s.a.aliases || []).slice(0, 3).join(", ") }),
          h("span", { cls: "ax-actor-s" }, [chip(plural(s.campaign, "campaign")), chip(plural(s.cve, "exploited CVE")), chip(plural(s.technique, "technique")), chip(plural(s.industry, "industry").replace("industrys", "industries"))])
        ]));
      });
      el.appendChild(l);
      el.appendChild(h("p", { cls: "ax-w-foot muted", text: "Source: MITRE ATT&CK, CISA advisories, abuse.ch ThreatFox · updated " + fmtDate(rel.dataset && rel.dataset.updatedAt) }));
    });
  };

  /* Emerging signals */
  W.signals = function (el) {
    return D.gi().then(function (gi) {
      head(el, "Emerging signals", "Official warnings, preparedness steps and policy shifts that may precede a threat.");
      var l = h("div", { cls: "ax-evlist" });
      gi.signals.slice(0, limit(el, 3)).forEach(function (e) { l.appendChild(eventRow(e, "short")); });
      if (!gi.signals.length) l.appendChild(h("p", { cls: "muted", text: "No emerging signals published." }));
      el.appendChild(l);
    });
  };

  /* Region distribution / category distribution */
  W.dist = function (el) {
    return D.gi().then(function (gi) {
      var key = el.getAttribute("data-key") || "category", d = (gi.exec.distribution || {})[key] || {};
      head(el, key === "region" ? "Events by region" : "Events by category", null);
      var max = Math.max.apply(null, Object.keys(d).map(function (k) { return d[k]; }).concat([1]));
      var l = h("ul", { cls: "ax-rlist" });
      Object.keys(d).sort(function (a, b) { return d[b] - d[a]; }).forEach(function (k) { l.appendChild(h("li", null, [h("span", { text: k }), h("span", { cls: "ax-rbar" }, h("i", { style: { width: (d[k] / max * 100).toFixed(0) + "%" } })), h("b", { text: String(d[k]) })])); });
      el.appendChild(l);
    });
  };

  /* Reports: daily editions and monthly summaries */
  W.reports = function (el) {
    return Promise.all([D.briefs(), D.monthly()]).then(function (r) {
      head(el, "Intelligence reports", "Daily briefs and monthly summaries; each is also available as a printable report.");
      var g = h("div", { cls: "ax-reports" });
      var a = h("ul", { cls: "ax-rep" }, [h("li", { cls: "hd", text: "Daily briefs" })]);
      (r[0].editions || []).slice(0, limit(el, 5)).forEach(function (e) { a.appendChild(h("li", null, [h("a", { href: ROOT + "threatwatch/index.html#" + e.edition, text: fmtDate(e.edition) }), h("span", { cls: "muted", text: e.kevAdded + " KEV · " + e.emergency + " act-now" })])); });
      var b = h("ul", { cls: "ax-rep" }, [h("li", { cls: "hd", text: "Monthly summaries" })]);
      (r[1].months || []).slice(0, limit(el, 5)).forEach(function (m) { b.appendChild(h("li", null, [h("a", { href: ROOT + "threatwatch/monthly.html#" + m.month, text: MON[+m.month.slice(5) - 1] + " " + m.month.slice(0, 4) }), h("span", { cls: "muted", text: m.kevAdded + " KEV" + (m.complete ? "" : " · in progress") })])); });
      g.appendChild(a); g.appendChild(b);
      el.appendChild(g);
    });
  };

  /* Source and pipeline health (visibility of system status) */
  W.health = function (el) {
    return Promise.all([D.status(), D.cveStatus(), D.gi(), D.latest()]).then(function (r) {
      var st = r[0], cs = r[1], gi = r[2], lt = r[3];
      head(el, "Intelligence sources & freshness", "Last successful collection for each feed. A failing source is shown, never hidden.");
      var rows = [["Global Intelligence", gi.last.last_verified, true, gi.last.cadence],
        ["ThreatWatch daily brief", st.lastSuccessAt, st.ok, "Edition " + (st.lastEdition || "—") + ", slot " + (st.lastSlot || "—")],
        ["CVE catalog (NVD sync)", cs.lastSuccessAt, cs.ok, num(cs.counts && cs.counts.total) + " CVEs"]];
      (lt.sources || []).forEach(function (s) { rows.push([s.name, s.fetchedAt, s.status === "ok", s.version ? "Version " + s.version : ""]); });
      var intel = (cs.sources && cs.sources.intel) || {};
      ["project-zero", "euvd", "metasploit", "exploitdb", "github-poc", "attack", "ctid-kev", "vulncheck"].forEach(function (k) {
        var x = intel[k]; if (!x || typeof x !== "object") return;
        rows.push([{ "project-zero": "Google Project Zero", euvd: "ENISA EUVD", metasploit: "Metasploit", exploitdb: "Exploit-DB", "github-poc": "PoC-in-GitHub", attack: "MITRE ATT&CK", "ctid-kev": "CTID KEV mappings", vulncheck: "VulnCheck" }[k], cs.lastSuccessAt, x.ok, x.ok === null ? (x.note || "Not configured") : num(x.count) + " records"]);
      });
      var l = h("ul", { cls: "ax-health" });
      rows.slice(0, limit(el, 20)).forEach(function (x) {
        var state = x[2] === true ? "ok" : x[2] === null ? "unk" : "crit";
        l.appendChild(h("li", { cls: "lv-" + state }, [h("i", { "aria-hidden": "true" }), h("span", { cls: "n", text: x[0] }), h("span", { cls: "s", text: state === "ok" ? "Healthy" : state === "unk" ? "Not configured" : "Failing" }), h("span", { cls: "muted", text: (x[1] ? ago(x[1]) : "") + (x[3] ? " · " + x[3] : "") })]));
      });
      el.appendChild(l);
    });
  };

  /* Global Intelligence matrix as cards (portal / unified overview) */
  W.events = function (el) {
    return D.gi().then(function (gi) {
      head(el, "Global threat overview", "Every active assessment, highest priority first.", ["Priority matrix →", ROOT + "global-intelligence/index.html#matrix-title"]);
      var cat = el.getAttribute("data-cat");
      var evs = gi.events.filter(function (e) { return !cat || e.primary_category === cat; }).sort(function (a, b) { return (lv(b.priority).r - lv(a.priority).r) || String(b.last_substantive_update).localeCompare(String(a.last_substantive_update)); });
      var g = h("div", { cls: "ax-cards" });
      evs.slice(0, limit(el, 9)).forEach(function (e) {
        g.appendChild(h("a", { cls: "ax-card lv-" + lv(e.priority).k, href: L.assessment(e.id) }, [
          h("div", { cls: "ax-ev-meta" }, [badge(e.priority), h("span", { cls: "muted", text: e.primary_category + " · " + (e.regions || []).join(", ") })]),
          h("h3", { text: e.title }),
          h("p", { text: (e.summary || "").split(/(?<=\.)\s/)[0] }),
          h("span", { cls: "ax-card-f muted", text: e.evidence_status + " · updated " + fmtDate(e.last_substantive_update) })
        ]));
      });
      el.appendChild(g);
    });
  };

  /* Daily Brief priority strip: Act now / Urgent / Monitor */
  W.briefpri = function (el) {
    return D.latest().then(function (lt) {
      var g = (lt.remediation && lt.remediation.groups) || {}, gd = (lt.remediation && lt.remediation.guidance) || {};
      var dr = document.body.hasAttribute("data-drawer");
      head(el, "Priority intelligence", "Today's edition at a glance. Select a CVE to " + (dr ? "open its intelligence record." : "see its full vulnerability record."));
      var row = h("div", { cls: "ax-pri3" });
      [["emergency", "Act now", "crit"], ["urgent", "High priority", "high"], ["routine", "Routine", "mod"], ["monitor", "Monitor", "low"]].forEach(function (k) {
        var ids = g[k[0]] || [];
        row.appendChild(h("div", { cls: "ax-pri lv-" + k[2] }, [
          h("div", { cls: "ax-pri-h" }, [h("span", { text: k[1] }), h("b", { text: String(ids.length) })]),
          h("p", { cls: "ax-sub2", text: gd[k[0]] || "" }),
          h("ul", null, ids.slice(0, 6).map(function (c) { return h("li", null, [h("a", { cls: "mono", href: L.validate(c), text: c, data: { rec: "cve", id: c } }), " ", h("a", { cls: "ax-act sm", href: L.investigate(c, "brief"), text: "Investigate" })]); }))
        ]));
      });
      el.appendChild(row);
      var ch = (lt.changes || []).slice(0, 5);
      if (ch.length) el.appendChild(h("div", { cls: "ax-changes" }, [h("h3", { text: "What changed since the last edition" }), h("ul", null, ch.map(function (c) { return h("li", null, [h("span", { cls: "mono", text: c.cve }), " — " + c.detail]); }))]));
    });
  };

  /* Table of contents for long report pages (built after the report renders) */
  W.toc = function (el) {
    var target = document.getElementById(el.getAttribute("data-target") || "brief-body");
    if (!target) return Promise.resolve();
    function build() {
      var hs = target.querySelectorAll(".doc-sec > h2, .paper > h2, h2[id]");
      if (!hs.length) return false;
      clear(el);
      el.appendChild(h("p", { cls: "ax-toc-h", text: "In this report" }));
      var ol = h("ol", { cls: "ax-toc" });
      hs.forEach(function (x) {
        if (!x.id) x.id = "sec-" + Math.random().toString(36).slice(2, 8);
        ol.appendChild(h("li", null, h("a", { href: "#" + x.id, text: x.textContent.replace(/^\d+\.\s*/, "") })));
      });
      el.appendChild(ol);
      el.appendChild(h("div", { cls: "ax-toc-acts" }, [h("button", { type: "button", cls: "ax-btn ghost", text: "Print / save as PDF", on: { click: function () { window.print(); } } })]));
      if ("IntersectionObserver" in window) {
        var links = ol.querySelectorAll("a"), io = new IntersectionObserver(function (es) {
          es.forEach(function (e) { if (e.isIntersecting) links.forEach(function (a) { a.classList.toggle("on", a.getAttribute("href") === "#" + e.target.id); }); });
        }, { rootMargin: "-20% 0px -70% 0px" });
        hs.forEach(function (x) { io.observe(x); });
      }
      return true;
    }
    if (!build()) { var mo = new MutationObserver(function () { if (build()) mo.disconnect(); }); mo.observe(target, { childList: true, subtree: true }); }
    return Promise.resolve();
  };

  /* Vulnerability Validation landing views (drive the page's existing significance filter) */
  W.vviews = function (el) {
    return D.cveStatus().then(function (cs) {
      var t = (cs.significance && cs.significance.tiers) || {}, total = cs.counts && cs.counts.total;
      var views = [["Critical", "Act now", "Immediate exploitation or urgent risk", t.Critical, "crit"], ["High", "High priority", "Significant, needs attention", t.High, "high"],
        ["Emerging", "Emerging", "Credible early-warning candidates", t.Emerging, "mod"], ["tracked", "All tracked", "Emerging and above", cs.significance && cs.significance.tracked, "info"],
        ["Watch", "Watchlist", "Under observation", t.Watch, "low"], ["", "All CVEs", "Full catalog via search", total, "unk"]];
      var sel = document.getElementById("vf-tier");
      el.setAttribute("role", "tablist"); el.setAttribute("aria-label", "Vulnerability views");
      views.forEach(function (v) {
        var b = h("button", { type: "button", role: "tab", cls: "ax-view lv-" + v[4], "aria-selected": sel && sel.value === v[0] ? "true" : "false" }, [h("span", { cls: "t", text: v[1] }), h("b", { text: num(v[3]) }), h("span", { cls: "s", text: v[2] })]);
        b.addEventListener("click", function () {
          if (!sel) return;
          sel.value = v[0]; sel.dispatchEvent(new Event("change", { bubbles: true })); sel.dispatchEvent(new Event("input", { bubbles: true }));
          el.querySelectorAll(".ax-view").forEach(function (x) { x.setAttribute("aria-selected", x === b ? "true" : "false"); });
        });
        el.appendChild(b);
      });
      if (sel) sel.addEventListener("change", function () { el.querySelectorAll(".ax-view").forEach(function (x, i) { x.setAttribute("aria-selected", views[i][0] === sel.value ? "true" : "false"); }); });
    });
  };

  /* Simple tab switcher: <div data-w="switch" data-panes="idA,idB" data-labels="A|B"> */
  W.switch = function (el) {
    var ids = (el.getAttribute("data-panes") || "").split(","), labels = (el.getAttribute("data-labels") || "").split("|");
    el.setAttribute("role", "tablist");
    ids.forEach(function (id, i) {
      var b = h("button", { type: "button", role: "tab", cls: "ax-tab", "aria-selected": i === 0 ? "true" : "false", text: labels[i] || id });
      b.addEventListener("click", function () {
        ids.forEach(function (x, j) { var p = document.getElementById(x); if (p) p.hidden = j !== i; });
        el.querySelectorAll(".ax-tab").forEach(function (t, j) { t.setAttribute("aria-selected", j === i ? "true" : "false"); });
      });
      el.appendChild(b);
      var p = document.getElementById(id); if (p && i) p.hidden = true;
    });
    return Promise.resolve();
  };

  /* Header freshness + system status */
  W.status = function (el) {
    return Promise.all([D.status(), D.gi()]).then(function (r) {
      var st = r[0], gi = r[1], ok = st.ok !== false;
      var t = st.lastSuccessAt || gi.last.generated_at;
      clear(el);
      el.className = (el.className.replace(/\blv-\w+/g, "") + " lv-" + (ok ? "ok" : "crit")).trim();
      el.appendChild(h("i", { "aria-hidden": "true" }));
      el.appendChild(h("span", { text: (ok ? "Live data · updated " : "Update failed · last success ") + ago(t) }));
      el.title = "ThreatWatch " + fmtTime(st.lastSuccessAt) + " · Global Intelligence " + fmtTime(gi.last.last_verified) + ". Rebuilt twice a day (7:00 AM and 7:00 PM ET).";
    });
  };
  W.alertcount = function (el) {
    return D.watch().then(function (ws) {
      var n = (ws.summary || []).filter(function (x) { return x.status === "red"; }).length;
      el.textContent = String(n); el.hidden = !n;
      if (el.parentNode) el.parentNode.setAttribute("aria-label", "Alerts: " + n + " technology areas need action now");
    });
  };
  W.edition = function (el) {
    return D.latest().then(function (lt) { el.textContent = fmtDate(lt.edition); });
  };

  /* ---------- record drawer (progressive disclosure: awareness → understanding → investigation → action) ---------- */
  var drawer, dBody, lastFocus;
  function ensureDrawer() {
    if (drawer) return;
    dBody = h("div", { cls: "ax-drawer-b" });
    drawer = h("aside", { cls: "ax-drawer", role: "dialog", "aria-modal": "true", "aria-labelledby": "ax-dr-t", hidden: true }, [
      h("div", { cls: "ax-drawer-scrim", on: { click: closeDrawer } }),
      h("div", { cls: "ax-drawer-p" }, [h("button", { type: "button", cls: "ax-drawer-x", "aria-label": "Close", text: "×", on: { click: closeDrawer } }), dBody])
    ]);
    document.body.appendChild(drawer);
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !drawer.hidden) closeDrawer(); });
  }
  function closeDrawer() { drawer.hidden = true; document.body.classList.remove("ax-noscroll"); if (lastFocus) lastFocus.focus(); }
  function sec(title, kids, lvl) { return h("section", { cls: "ax-dsec" }, [h("h3", null, [lvl ? h("span", { cls: "ax-lvl", text: lvl }) : null, title]), kids]); }
  function actions(list) { return h("div", { cls: "ax-dacts" }, list.filter(Boolean)); }
  function share(url) {
    return h("button", { type: "button", cls: "ax-act", text: "Share", on: { click: function (e) {
      var b = e.currentTarget;
      (navigator.clipboard ? navigator.clipboard.writeText(url) : Promise.reject()).then(function () { b.textContent = "Link copied"; }, function () { b.textContent = url; });
    } } });
  }
  function exportBtn(obj, name) {
    return h("button", { type: "button", cls: "ax-act", text: "Export", on: { click: function () {
      var a = h("a", { href: URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" })), download: name + ".json" });
      document.body.appendChild(a); a.click(); a.remove();
    } } });
  }
  AX.openRecord = function (type, id) {
    ensureDrawer(); lastFocus = document.activeElement;
    clear(dBody); dBody.appendChild(h("p", { cls: "muted", text: "Loading " + id + "…" }));
    drawer.hidden = false; document.body.classList.add("ax-noscroll");
    var p = type === "cve" ? D.cve(id).then(function (r) { return cveRecord(id, r); }) : D.gi().then(function (gi) { return eventRecord(gi.events.concat(gi.signals).filter(function (e) { return e.id === id; })[0]); });
    p.then(function (n) { clear(dBody); dBody.appendChild(n); var t = dBody.querySelector("h2"); if (t) { t.setAttribute("tabindex", "-1"); t.focus(); } })
      .catch(function () { clear(dBody); dBody.appendChild(h("p", { text: "This record could not be loaded. " }, h("a", { href: type === "cve" ? L.validate(id) : L.assessment(id), text: "Open the full page" }))); });
  };
  function cveRecord(id, r) {
    if (!r) return h("div", null, [h("h2", { id: "ax-dr-t", text: id }), h("p", { text: "No AEGIS record is stored for this CVE yet." }), actions([h("a", { cls: "ax-act", href: L.validate(id), text: "Search in Vulnerability Validation" })])]);
    var s = r.significance || {}, ex = r.exploitation || {}, c = r.cvss || {};
    var epss = null;
    var tierMap = { Critical: "Emergency", High: "Urgent", Emerging: "Routine", Watch: "Monitor" };
    var vadv = (r.vendorRefs || [])[0] || ((r.vendorAdvisories || [])[0] && { url: r.vendorAdvisories[0].url });
    var n = h("div", { cls: "ax-rec" }, [
      h("p", { cls: "ax-rec-k", text: "Intelligence record · CVE" }),
      h("h2", { id: "ax-dr-t", cls: "mono", text: r.cve }),
      h("p", { cls: "ax-rec-sub", text: (r.vendor ? r.vendor + " " : "") + (r.product || "") }),
      sec("What happened", [
        h("p", { text: r.title || r.description }),
        h("table", { cls: "ax-kv" }, h("tbody", null, [
          ["AEGIS significance", badge(tierMap[s.tier] || "Monitor", s.tier || "Not scored")],
          ["Technical severity (CVSS)", c.score != null ? c.score + " " + (c.severity || "") + " (v" + c.version + ")" : "Not scored"],
          ["Exploitation status", ex.inTheWild ? "Confirmed / reported in the wild" : r.kev ? "Confirmed (CISA KEV)" : (r.pocs && r.pocs.count) ? "Public exploit code exists; exploitation not confirmed" : "Not confirmed"],
          ["CISA KEV", r.kev ? "Added " + r.kev.dateAdded + " · due " + r.kev.dueDate : "Not listed"],
          ["Published", fmtDate(r.published)],
          ["NVD status", r.nvdStatus || "—"]
        ].map(function (x) { return h("tr", null, [h("th", { scope: "row", text: x[0] }), h("td", null, x[1])]); })))
      ], "Level 1"),
      sec("Why AEGIS is tracking it", [
        h("p", null, s.ratingBasis ? Object.keys(s.ratingBasis).filter(function (k) { return s.ratingBasis[k] && s.ratingBasis[k] !== "unknown"; }).map(function (k) { return h("span", { cls: "ax-chip", text: k + ": " + s.ratingBasis[k] }); }) : "No significance rationale recorded."),
        s.trackingSignals && s.trackingSignals.length ? h("p", { cls: "muted", text: "Tracking signals: " + s.trackingSignals.join(", ") + (s.decidedBy ? " · decided by rule " + s.decidedBy : "") + (s.finalScore != null ? " · score " + s.finalScore : "") }) : null
      ], "Level 2"),
      sec("Evidence & exposure", [
        h("ul", { cls: "ax-dlist" }, (ex.sources || []).map(function (x) { return h("li", null, [h("a", { href: x.url, rel: "noopener noreferrer", target: "_blank", text: x.source }), " · " + (x.date || "")]); }).concat(
          (r.affected || []).slice(0, 6).map(function (a) { return h("li", null, [h("span", { cls: "mono", text: a.vendor + ":" + a.product }), " " + (a.versions || "")]); }))),
        (r.intel && (r.intel.groups || []).length) ? h("p", null, ["Linked actors: ", (r.intel.groups || []).map(function (g) { return g.name || g; }).join(", ")]) : null
      ], "Level 3"),
      sec("What to do", [
        h("p", { text: r.kev ? r.kev.requiredAction : "Determine whether affected versions are deployed and review the vendor's guidance before acting." }),
        actions([
          h("a", { cls: "ax-act pri", href: L.validate(r.cve), text: "View details" }),
          h("a", { cls: "ax-act", href: L.investigate(r.cve, "home"), text: "Investigate" }),
          h("a", { cls: "ax-act", href: L.validate(r.cve) + "#plan", text: "Validate exposure" }),
          vadv ? h("a", { cls: "ax-act", href: vadv.url, rel: "noopener noreferrer", target: "_blank", text: "View advisory" }) : null,
          h("a", { cls: "ax-act", href: "https://nvd.nist.gov/vuln/detail/" + r.cve, rel: "noopener noreferrer", target: "_blank", text: "View evidence (NVD)" }),
          monBtn(r.cve), share(new URL(L.validate(r.cve), location.href).href), exportBtn(r, r.cve)
        ])
      ], "Level 4")
    ]);
    return n;
  }
  function eventRecord(e) {
    if (!e) return h("p", { text: "Assessment not found." });
    return h("div", { cls: "ax-rec" }, [
      h("p", { cls: "ax-rec-k", text: "Intelligence record · " + e.id }),
      h("h2", { id: "ax-dr-t", text: e.title }),
      h("div", { cls: "ax-ev-meta" }, [badge(e.priority), chip(e.evidence_status, "ev"), chip(e.primary_category), e.trend ? chip(e.trend, "trend") : null]),
      sec("What happened", h("p", { text: e.summary }), "Level 1"),
      sec("Why it matters", h("p", { text: e.priority_rationale || e.impact_assessment }), "Level 2"),
      sec("Evidence", [
        h("ul", { cls: "ax-dlist" }, (e.confirmed_facts || []).slice(0, 4).map(function (f) { return h("li", { text: f.text }); })),
        h("p", { cls: "muted", text: (e.sources || []).length + " cited sources, " + (e.independent_sources || "—") + " independent." })
      ], "Level 3"),
      sec("What to do", [
        h("ul", { cls: "ax-dlist" }, (e.monitoring_actions || []).map(function (a) { return h("li", { text: a }); })),
        actions([h("a", { cls: "ax-act pri", href: L.assessment(e.id), text: "View full assessment" }),
          (e.threatwatch_cves || [])[0] ? h("a", { cls: "ax-act", href: L.investigate(e.threatwatch_cves[0], "assessment"), text: "Investigate " + e.threatwatch_cves[0] }) : null,
          monBtn(e.id), share(new URL(L.assessment(e.id), location.href).href), exportBtn(e, e.id)])
      ], "Level 4")
    ]);
  }
  /* Any element with data-rec/data-id opens the drawer when the page opts in (body[data-drawer]) */
  document.addEventListener("click", function (e) {
    if (!document.body.hasAttribute("data-drawer") || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey) return;
    var a = e.target.closest && e.target.closest("[data-rec]");
    if (!a) return;
    e.preventDefault();
    AX.openRecord(a.getAttribute("data-rec"), a.getAttribute("data-id"));
  });

  /* ---------- shell ---------- */
  function pref(k, v) { try { if (v === undefined) return localStorage.getItem("aegis-ui-" + k); localStorage.setItem("aegis-ui-" + k, v); } catch (e) { return null; } }
  AX.pref = pref;
  function shell() {
    var search = document.getElementById("ax-search");
    if (search) {
      var input = search.querySelector("input");
      search.addEventListener("submit", function (e) { e.preventDefault(); var u = AX.route(input.value); if (u) location.assign(u); });
      document.addEventListener("keydown", function (e) {
        if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); input.focus(); }
      });
    }
    document.querySelectorAll("[data-ax-toggle]").forEach(function (b) {
      var k = b.getAttribute("data-ax-toggle"), cls = "ax-" + k;
      if (k === "sidebar") return; /* the desktop sidebar is always the icon rail: no toggle */
      b.setAttribute("aria-pressed", DOC.classList.contains(cls) ? "true" : "false");
      b.addEventListener("click", function () {
        var on = DOC.classList.toggle(cls);
        b.setAttribute("aria-pressed", on ? "true" : "false");
        if (k === "sidebar") pref("sidebar", on ? "collapsed" : "open");
        if (k === "menu") b.setAttribute("aria-expanded", on ? "true" : "false");
      });
    });
    navRail();
    document.querySelectorAll("[data-ax-theme]").forEach(function (b) {
      function sync() { var t = DOC.getAttribute("data-theme") || "dark"; b.setAttribute("aria-label", "Switch to " + (t === "dark" ? "light" : "dark") + " mode"); b.title = b.getAttribute("aria-label"); b.setAttribute("data-mode", t); }
      sync();
      b.addEventListener("click", function () { var t = DOC.getAttribute("data-theme") === "light" ? "dark" : "light"; DOC.setAttribute("data-theme", t); pref("theme", t); sync(); });
    });
    document.querySelectorAll("[data-ax-show]").forEach(function (b) {
      b.addEventListener("click", function () {
        var t = document.getElementById(b.getAttribute("data-ax-show")); if (!t) return;
        var vis = t.classList.toggle("sr-only") === false;
        b.textContent = vis ? "Hide table view" : "Table view";
        if (vis) t.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });
    document.querySelectorAll("[data-ax-density]").forEach(function (sel) {
      sel.value = DOC.getAttribute("data-density") || "comfortable";
      sel.addEventListener("change", function () { DOC.setAttribute("data-density", sel.value); pref("density", sel.value); });
    });
  }

  /* Desktop sidebar: always collapsed to icons; hovering or focusing an icon shows its name beside it. */
  function navRail() {
    var side = document.getElementById("ax-side");
    if (!side) return;
    function sync() { DOC.classList.toggle("ax-sidebar", window.innerWidth > 900); }
    sync();
    window.addEventListener("resize", sync);
    var tip = h("div", { cls: "ax-rail-tip", role: "tooltip", id: "ax-rail-tip", hidden: true });
    document.body.appendChild(tip);
    /* Footer links (Privacy, Contact) become rail icons too, so they stay reachable when collapsed. */
    var FOOT_ICON = { privacy: "M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6zM9 12l2 2 4-4", mailto: "M3 6h18v12H3zM3 7l9 6 9-6" };
    side.querySelectorAll(".as-foot a").forEach(function (a) {
      var d = /^mailto:/.test(a.getAttribute("href")) ? FOOT_ICON.mailto : FOOT_ICON.privacy;
      var name = a.textContent.trim();
      a.textContent = "";
      a.insertAdjacentHTML("afterbegin", '<svg class="ax-i" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' + d + '"/></svg>');
      a.appendChild(h("span", { cls: "ax-nav-t", text: name }));
      a.classList.add("as-foot-a");
    });
    side.querySelectorAll(".ax-nav a, .as-foot a").forEach(function (a) {
      var t = a.querySelector(".ax-nav-t"), name = (t && t.textContent) || a.getAttribute("title") || "";
      if (!name) return;
      a.removeAttribute("title");
      a.setAttribute("aria-label", name);
      function show() {
        if (!DOC.classList.contains("ax-sidebar")) return;
        var r = a.getBoundingClientRect();
        tip.textContent = name;
        tip.hidden = false;
        tip.style.top = (r.top + r.height / 2) + "px";
        tip.style.left = (r.right + 10) + "px";
        a.setAttribute("aria-describedby", "ax-rail-tip");
      }
      function hide() { tip.hidden = true; a.removeAttribute("aria-describedby"); }
      a.addEventListener("mouseenter", show);
      a.addEventListener("focus", show);
      a.addEventListener("mouseleave", hide);
      a.addEventListener("blur", hide);
    });
    side.addEventListener("scroll", function () { tip.hidden = true; });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") tip.hidden = true; });
  }

  function mountAll() {
    shell();
    document.querySelectorAll("[data-w]").forEach(function (el) {
      var fn = W[el.getAttribute("data-w")];
      if (!fn) return;
      el.classList.add("ax-w", "ax-w-" + el.getAttribute("data-w"));
      el.setAttribute("aria-busy", "true");
      Promise.resolve().then(function () { return fn(el); }).catch(function (err) {
        el.appendChild(h("p", { cls: "ax-err", text: "This panel could not load its data. " + (err && err.message ? "(" + err.message + ")" : "") }));
      }).then(function () { el.removeAttribute("aria-busy"); });
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mountAll); else mountAll();
})();
