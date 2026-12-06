/* AEGIS Version 2.1: unified three-column intelligence workspace.
 *
 * Every page follows one model: Understand (left: assessment) · Explore (centre: workspace) · Quantify (right: statistics).
 * The three panels share one intelligence context (perspective, filters and the selected record), so selecting a
 * country, CVE, alert, advisory or graph node updates the assessment and the statistics together.
 * Unknown information is labelled "Unknown", never shown as zero. All data is read live from the AEGIS data files.
 */
(function () {
  "use strict";
  var AX = window.AX; if (!AX) return;
  var h = AX.h, sv = AX.sv, clear = AX.clear, D = AX.data, lv = AX.lv, badge = AX.badge, chip = AX.chip, L = AX.link, num = AX.num, fmtDate = AX.fmtDate, ago = AX.ago;
  var ROOT = AX.root;
  var host = document.querySelector("[data-ws]");
  if (!host) return;
  var PAGE = host.getAttribute("data-ws");
  var MAPMODE = document.documentElement.getAttribute("data-map") || "choropleth";
  var $ = function (id) { return document.getElementById(id); };
  var LP = $("ws-l"), CP = $("ws-c"), RP = $("ws-r"), FB = $("ax-filters"), PB = $("ax-persp");

  /* ---------------- profile (personalisation, stored in this browser only) ---------------- */
  var PKEY = "aegis-ui-profile-v1", WKEY = "aegis-my-watchlist-v1";
  function load(k) { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch (e) { return null; } }
  function profile() { var p = load(PKEY) || {}; return { regions: p.regions || [], sectors: p.sectors || [], interests: p.interests || [], techs: p.techs || [], vendors: p.vendors || [] }; }
  function watchlist() { var w = load(WKEY) || {}; return { areas: w.areas || [], terms: w.terms || [] }; }

  /* ---------------- shared context ---------------- */
  var subs = [], ctx = { persp: "all", sel: null, f: {} };
  AX.ctx = {
    get: function () { return ctx; },
    set: function (p) { for (var k in p) ctx[k] = p[k]; subs.forEach(function (f) { try { f(ctx, p); } catch (err) { console.error(err); } }); },
    on: function (f) { subs.push(f); }
  };

  /* ---------------- small builders ---------------- */
  function sec(title, kids, cls) { return h("section", { cls: "as-sec" + (cls ? " " + cls : "") }, [h("h3", { text: title }), kids]); }
  function head(el, kicker, title) {
    clear(el);
    var ph = h("div", { cls: "ws-ph" }, [h("span", { cls: "ws-k", text: kicker }), h("h2", { text: title })]);
    if (el === CP && PAGE !== "home" && PAGE !== "gi") {
      var on = host.classList.contains("ws-expanded");
      ph.appendChild(h("button", { type: "button", cls: "ax-act sm ws-exp", "aria-pressed": String(on), text: on ? "Show side panels" : "Expand workspace", on: { click: function (e) {
        var x = host.classList.toggle("ws-expanded"); e.currentTarget.setAttribute("aria-pressed", String(x)); e.currentTarget.textContent = x ? "Show side panels" : "Expand workspace";
      } } }));
    }
    el.appendChild(ph);
  }
  function stat(label, value, sub, cls, frac, open) {
    var unknown = value === null || value === undefined || value === "unknown";
    var act = typeof open === "function" && !unknown;
    return h(act ? "button" : "div", act ? { type: "button", cls: "st st-act" + (cls ? " lv-" + cls : ""), title: "Show the records behind this number", "aria-label": label + ": " + (typeof value === "number" ? num(value) : value) + ". Show the records", on: { click: function () { open(label, value); } } } : { cls: "st" + (cls ? " lv-" + cls : "") }, [
      h("span", { cls: "st-l", text: label }),
      h("span", { cls: "st-v" + (unknown ? " unk" : ""), text: unknown ? "Unknown" : (typeof value === "number" ? num(value) : value) }),
      sub ? h("span", { cls: "st-s", text: sub }) : null,
      frac != null && !unknown ? h("span", { cls: "st-b" }, h("i", { style: { width: Math.max(2, Math.min(100, frac * 100)).toFixed(0) + "%" } })) : null
    ]);
  }
  function stats(list) { return h("div", { cls: "sts" }, list); }
  /* Reader panel: a Quantify number (or bar) opens the records behind it at the top of the workspace. */
  function drill(title, body, note, kicker) {
    var old = CP.querySelector(".ws-drill"); if (old) old.remove();
    var box = h("section", { cls: "ws-drill", tabindex: "-1", "aria-label": title }, [
      h("div", { cls: "ws-drill-h" }, [h("div", null, [h("span", { cls: "ws-k", text: kicker || "Behind the number" }), h("h3", { text: title })]),
        h("button", { type: "button", cls: "ax-act sm", text: "Close", on: { click: function () { box.remove(); } } })]),
      note ? h("p", { cls: "ws-drill-n", text: note }) : null,
      body && (!Array.isArray(body) || body.length) ? body : empty("No records behind this number in the current view.")]);
    var ph = CP.querySelector(".ws-ph");
    if (ph && ph.nextSibling) CP.insertBefore(box, ph.nextSibling); else CP.appendChild(box);
    if (AX.showPane) AX.showPane("ws-c");
    try { box.focus({ preventScroll: true }); } catch (e) { box.focus(); }
    box.scrollIntoView({ block: "start", behavior: "smooth" });
  }
  function drillList(items, max) {
    max = max || 50;
    if (!items.length) return null;
    return h("div", null, [items.length > max ? h("p", { cls: "muted", text: "Showing the first " + max + " of " + num(items.length) + "." }) : null].concat(items.slice(0, max)));
  }
  function bars(obj, opts) {
    opts = opts || {};
    var keys = (opts.order ? opts.order.filter(function (k) { return obj[k] != null; }) : Object.keys(obj).sort(function (a, b) { return obj[b] - obj[a]; })).slice(0, opts.max || 8), max = Math.max.apply(null, keys.map(function (k) { return obj[k]; }).concat([1]));
    return h("ul", { cls: "hb" }, keys.map(function (k) {
      var kids = [h("span", { cls: "hb-k", text: k }), h("span", { cls: "hb-b" }, h("i", { style: { width: (obj[k] / max * 100).toFixed(0) + "%" } })), h("b", { text: num(obj[k]) })];
      var c = opts.cls ? "lv-" + opts.cls(k) : "";
      if (!opts.pick) return h("li", { cls: c }, kids);
      return h("li", { cls: c }, h("button", { type: "button", cls: "hb-act", title: "Show the records", "aria-label": k + ": " + num(obj[k]) + ". Show the records", on: { click: function () { opts.pick(k); } } }, kids));
    }));
  }
  function count(arr, fn) { var o = {}; arr.forEach(function (x) { [].concat(fn(x) || []).forEach(function (k) { if (k) o[k] = (o[k] || 0) + 1; }); }); return o; }
  function empty(text, action) { return h("div", { cls: "ws-empty" }, [h("p", { text: text }), action || null]); }
  function personalizeBtn(label) { return h("button", { type: "button", cls: "ax-act", text: label || "Personalize", on: { click: openProfile } }); }
  function table(cols, rows, onRow, selKey) {
    var tb = h("tbody");
    rows.forEach(function (r) {
      var tr = h("tr", { tabindex: onRow ? "0" : null, cls: selKey && r.key === selKey ? "sel" : "", "aria-selected": onRow ? String(!!(selKey && r.key === selKey)) : null }, r.cells.map(function (c, i) { return h(i === 0 ? "th" : "td", i === 0 ? { scope: "row" } : null, c); }));
      if (onRow) {
        tr.addEventListener("click", function (e) { if (e.target.closest("a,button")) return; onRow(r); });
        tr.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onRow(r); } });
      }
      tb.appendChild(tr);
    });
    return h("div", { cls: "ws-tw" }, h("table", { cls: "ws-t" + (onRow ? " pick" : "") }, [h("thead", null, h("tr", null, cols.map(function (c) { return h("th", { scope: "col", text: c }); }))), tb]));
  }
  function pager(total, shown, more) {
    if (shown >= total) return h("p", { cls: "ws-pg", text: num(total) + " record" + (total === 1 ? "" : "s") });
    return h("p", { cls: "ws-pg" }, [num(shown) + " of " + num(total) + " shown · ", h("button", { type: "button", cls: "ax-act sm", text: "Show 50 more", on: { click: more } })]);
  }
  function pct(x) { return x == null ? "Unknown" : (x * 100).toFixed(x < 0.1 ? 1 : 0) + "%"; }
  function within(ts, hours, ref) { var t = new Date(ts).getTime(); return t && ((ref || Date.now()) - t) <= hours * 3600e3; }

  /* ---------------- category tabs + filters ----------------
     The tab row above the workspace holds each page's categories (personal perspectives were retired on 6 Dec 2026). */
  var PERSP = { geo: [["all", "Global"]], vuln: [["all", "All"]], alert: [["all", "All Alerts"]] };
  var setFor = { home: "geo", gi: "geo", brief: "vuln", monthly: "geo", validate: "vuln", advisories: "vuln", map: "vuln", alerts: "alert" }[PAGE] || "geo";
  var TABS = null;
  function renderPersp() {
    if (!PB) return;
    clear(PB);
    if (!TABS) return;
    var key = TABS[0];
    PB.setAttribute("role", "tablist"); PB.setAttribute("aria-label", TABS[2]);
    TABS[1].forEach(function (o, i) {
      var b = h("button", { type: "button", role: "tab", cls: "ps", "aria-selected": String(ctx.f[key] === o[0]), tabindex: ctx.f[key] === o[0] ? "0" : "-1", text: o[1], on: { click: function () {
        var f = {}; for (var k in ctx.f) f[k] = ctx.f[k]; f[key] = o[0];
        try { history.replaceState(null, "", location.pathname + location.search + "#" + TABS[3] + "=" + encodeURIComponent(o[0])); } catch (e) { }
        renderPersp(); AX.ctx.set({ f: f, sel: null });
      } } });
      b.addEventListener("keydown", function (e) {
        var d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0; if (!d) return;
        e.preventDefault(); var bs = PB.querySelectorAll(".ps"), n = bs[(i + d + bs.length) % bs.length]; n.click(); PB.querySelectorAll(".ps")[(i + d + bs.length) % bs.length].focus();
      });
      PB.appendChild(b);
    });
  }
  /* catTabs(key, [[value, label]…], aria label, default): the page's category tabs; #tab=<value> deep-links one. */
  function catTabs(key, opts, label, def) {
    var m = location.hash.match(/^#tab=([^&]+)/), want = m ? decodeURIComponent(m[1]) : null;
    TABS = [key, opts, label, "tab"];
    ctx.f[key] = opts.some(function (o) { return o[0] === want; }) ? want : (def || opts[0][0]);
    renderPersp();
  }
  function chips(key, opts, label) {
    var wrap = h("div", { cls: "fc", role: "group", "aria-label": label });
    wrap.appendChild(h("span", { cls: "fc-l", text: label }));
    if (ctx.f[key] == null) ctx.f[key] = opts[0][0];
    opts.forEach(function (o) {
      var b = h("button", { type: "button", cls: "fcb", "aria-pressed": String(ctx.f[key] === o[0]), text: o[1] });
      b.addEventListener("click", function () {
        wrap.querySelectorAll(".fcb").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
        var f = {}; for (var k in ctx.f) f[k] = ctx.f[k]; f[key] = o[0];
        AX.ctx.set({ f: f, sel: null });
      });
      wrap.appendChild(b);
    });
    return wrap;
  }
  function searchBox(key, ph) {
    var i = h("input", { type: "search", cls: "fs", placeholder: ph, "aria-label": ph, maxlength: "80" }), t;
    i.addEventListener("input", function () { clearTimeout(t); t = setTimeout(function () { var f = {}; for (var k in ctx.f) f[k] = ctx.f[k]; f[key] = i.value.trim().toLowerCase(); AX.ctx.set({ f: f }); }, 200); });
    return i;
  }

  /* ---------------- personalise dialog ---------------- */
  var dlg;
  function openProfile() {
    Promise.all([D.rel(), AX.opt("threatwatch/data/watch/watchlist.json", { watches: [] })]).then(function (r) {
      var p = profile();
      if (dlg) dlg.remove();
      var industries = r[0].nodes.filter(function (n) { return n.type === "industry"; }).map(function (n) { return n.label; }).sort();
      var groups = [
        ["regions", "My Region", ["Africa", "Asia-Pacific", "Europe", "Latin America", "Middle East", "North America"]],
        ["sectors", "My Sector", industries],
        ["interests", "My Interests (global event categories)", ["Military", "Geopolitical", "Cybersecurity", "Critical Infrastructure", "Humanitarian", "AI", "Environmental"]],
        ["techs", "My Technologies (AEGIS technology watch areas)", r[1].watches.map(function (w) { return w.id + "|" + w.name; })]
      ];
      var form = h("form", { cls: "pf", method: "dialog" });
      groups.forEach(function (g) {
        var fs = h("fieldset", null, [h("legend", { text: g[1] })]);
        var box = h("div", { cls: "pf-opts" });
        g[2].forEach(function (o) {
          var parts = o.split("|"), val = parts[0], txt = parts[1] || parts[0];
          box.appendChild(h("label", null, [h("input", { type: "checkbox", name: g[0], value: val, checked: p[g[0]].indexOf(val) >= 0 ? true : null }), " " + txt]));
        });
        fs.appendChild(box); form.appendChild(fs);
      });
      var vend = h("input", { type: "text", name: "vendors", value: p.vendors.join(", "), placeholder: "e.g. Microsoft, Cisco, Fortinet", maxlength: "300" });
      form.appendChild(h("fieldset", null, [h("legend", { text: "My Vendors" }), h("label", { cls: "pf-full" }, ["Comma-separated vendor names ", vend])]));
      form.appendChild(h("p", { cls: "pf-note", text: "Saved only in this browser. My Watchlist uses the same list as the Alerts page (technology areas and terms)." }));
      form.appendChild(h("div", { cls: "pf-acts" }, [
        h("button", { type: "button", cls: "ax-btn ghost", text: "Cancel", on: { click: function () { dlg.close(); } } }),
        h("button", { type: "submit", cls: "ax-btn", text: "Save perspective" })
      ]));
      form.addEventListener("submit", function (e) {
        e.preventDefault();
        var np = { vendors: vend.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean).slice(0, 30) };
        ["regions", "sectors", "interests", "techs"].forEach(function (k) { np[k] = Array.prototype.map.call(form.querySelectorAll("input[name='" + k + "']:checked"), function (i) { return i.value; }); });
        try { localStorage.setItem(PKEY, JSON.stringify(np)); } catch (err) { }
        dlg.close(); AX.ctx.set({ sel: null });
      });
      dlg = h("dialog", { cls: "pf-dlg", "aria-labelledby": "pf-t" }, [h("h2", { id: "pf-t", text: "Personalize your perspective" }), form]);
      document.body.appendChild(dlg);
      if (dlg.showModal) dlg.showModal(); else dlg.setAttribute("open", "");
    });
  }

  /* ---------------- perspective matching ---------------- */
  var SECTOR_WORDS = { "Energy & utilities": /energy|oil|gas|power|grid|electric|nuclear|pipeline/i, "Healthcare": /health|hospital|medical|pharma/i,
    "Telecommunications": /telecom|cable|internet|satellite|5g/i, "Transportation & logistics": /shipping|maritime|port|aviation|airport|rail|logistic|strait/i,
    "Government": /government|ministry|election|parliament/i, "Defense & military": /military|defen[cs]e|strike|missile|army|naval/i,
    "Financial services": /bank|financ|currency|market|sanction/i, "Critical infrastructure": /infrastructure|water|grid|power/i,
    "Technology & IT": /cyber|software|technology|data|cloud/i, "Education & research": /universit|research|school/i, "Manufacturing": /manufactur|factory|industrial|semiconductor/i,
    "Aerospace": /aerospace|space|satellite|aviation/i, "Cryptocurrency": /crypto|bitcoin/i, "NGOs & civil society": /humanitarian|aid|ngo|refugee/i, "Legal": /court|legal|law/i };
  function needs(key) {
    var p = profile(), w = watchlist();
    var map = { region: [p.regions, "region"], sector: [p.sectors, "sector"], interests: [p.interests, "interests"], techs: [p.techs, "technologies"], vendors: [p.vendors, "vendors"], watchlist: [w.areas.concat(w.terms), "watchlist"] };
    var m = map[key];
    return m && !m[0].length ? m[1] : null;
  }
  function eventMatch(e, key) {
    var p = profile(), w = watchlist(), txt = (e.title + " " + e.summary + " " + (e.countries || []).join(" ")).toLowerCase();
    if (key === "priority") return e.priority === "CRITICAL" || e.priority === "HIGH";
    if (key === "cyber") return e.primary_category === "Cybersecurity" || (e.secondary_categories || []).indexOf("Cybersecurity") >= 0 || (e.threatwatch_cves || []).length > 0;
    if (key === "region") return (e.regions || []).some(function (r) { return r === "Global" || p.regions.indexOf(r) >= 0; });
    if (key === "sector") return p.sectors.some(function (s) { return SECTOR_WORDS[s] && SECTOR_WORDS[s].test(txt); });
    if (key === "interests") return p.interests.indexOf(e.primary_category) >= 0 || (e.secondary_categories || []).some(function (c) { return p.interests.indexOf(c) >= 0; });
    if (key === "watchlist") return w.terms.some(function (t) { t = t.toLowerCase(); return e.id.toLowerCase() === t || txt.indexOf(t) >= 0 || (e.threatwatch_cves || []).indexOf(t.toUpperCase()) >= 0; });
    return true;
  }
  var techRe = null, sectorCves = null;
  function prepVuln() {
    return Promise.all([AX.opt("threatwatch/data/watch/watchlist.json", { watches: [] }), D.rel()]).then(function (r) {
      var byId = {}; r[0].watches.forEach(function (w) { byId[w.id] = w; });
      techRe = function (ids) {
        var words = []; ids.forEach(function (id) { var w = byId[id]; if (w) words = words.concat(w.vendors || [], w.products || []); });
        if (!words.length) return null;
        return new RegExp("\\b(" + words.map(function (s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }).join("|") + ")\\b", "i");
      };
      var rel = r[1], nb = {}, typ = {};
      rel.nodes.forEach(function (n) { typ[n.id] = n; nb[n.id] = []; });
      rel.edges.forEach(function (e) { if (nb[e.source]) nb[e.source].push(e.target); if (nb[e.target]) nb[e.target].push(e.source); });
      sectorCves = function (sectors) {
        var out = {};
        rel.nodes.forEach(function (n) {
          if (n.type !== "industry" || sectors.indexOf(n.label) < 0) return;
          nb[n.id].forEach(function (c) { nb[c].forEach(function (x) { if (typ[x] && typ[x].type === "cve") out[typ[x].label] = 1; }); if (typ[c] && typ[c].type === "cve") out[typ[c].label] = 1; });
        });
        return out;
      };
    });
  }
  function vulnMatcher(key) {
    var p = profile(), w = watchlist();
    if (key === "techs") { var re = techRe(p.techs); return function (id, vendor, product) { return re ? re.test(vendor + " " + product) : false; }; }
    if (key === "vendors") { var vs = p.vendors.map(function (v) { return v.toLowerCase(); }); return function (id, vendor) { vendor = (vendor || "").toLowerCase(); return vs.some(function (v) { return vendor.indexOf(v) >= 0; }); }; }
    if (key === "sector") { var sc = sectorCves(p.sectors); return function (id) { return !!sc[id]; }; }
    if (key === "watchlist") {
      var re2 = techRe(w.areas), terms = w.terms.map(function (t) { return t.toLowerCase(); });
      return function (id, vendor, product) { var s = (id + " " + vendor + " " + product).toLowerCase(); return (re2 && re2.test(vendor + " " + product)) || terms.some(function (t) { return s.indexOf(t) >= 0; }); };
    }
    return function () { return true; };
  }
  function perspNote() {
    var lab = (PERSP[setFor].filter(function (p) { return p[0] === ctx.persp; })[0] || [0, "Global"])[1];
    return ctx.persp === "all" ? null : h("p", { cls: "ws-persp-note" }, ["Showing: ", h("strong", { text: lab })].concat(setFor === "geo" ? [] : [" · ", h("a", { href: "#", role: "button", cls: "linkish", text: "change", on: { click: openProfile } })]));
  }
  function needGate(panel) {
    var n = needs(ctx.persp);
    if (!n) return false;
    clear(panel);
    panel.appendChild(empty("Your " + n + " is not set, so this perspective has no records yet. Matches are unknown until you choose it.", personalizeBtn("Set your " + n)));
    return true;
  }

  /* ---------------- world map ---------------- */
  var ALIAS = { "United States": "United States of America", "Democratic Republic of the Congo": "Dem. Rep. Congo", "Turkiye": "Turkey", "Türkiye": "Turkey", "South Sudan": "S. Sudan",
    "Central African Republic": "Central African Rep.", "Bosnia and Herzegovina": "Bosnia and Herz.", "Czech Republic": "Czechia", "Ivory Coast": "Côte d'Ivoire",
    "Dominican Republic": "Dominican Rep.", "Palestinian Territories": "Palestine", "Gaza": "Palestine", "West Bank": "Palestine", "Republic of the Congo": "Congo", "UK": "United Kingdom" };
  var K = { 4: "crit", 3: "high", 2: "mod", 1: "low" }, PN = ["", "LOW", "MODERATE", "HIGH", "CRITICAL"];
  function byCountry(events) {
    var m = {};
    events.forEach(function (e) { (e.countries || []).forEach(function (cn) { var k = ALIAS[cn] || cn; if (!m[k]) m[k] = { name: cn, max: 0, n: 0, ev: [] }; m[k].max = Math.max(m[k].max, lv(e.priority).r); m[k].n++; m[k].ev.push(e); }); });
    return m;
  }
  function worldMap(el, events, selKey, onPick) {
    return D.world().then(function (wd) {
      var m = byCountry(events), maxN = 1;
      Object.keys(m).forEach(function (k) { maxN = Math.max(maxN, m[k].n); });
      var s = sv("svg", { viewBox: "0 0 " + wd.w + " " + wd.h, cls: "wm wm-" + MAPMODE, role: "group", "aria-label": "World map of documented event locations. Select a country to update the assessment and statistics." });
      var marks = [];
      wd.countries.forEach(function (c) {
        var x = m[c.n], cls = "cty" + (x && MAPMODE === "choropleth" ? " lv-" + K[x.max] : "") + (x ? " has" : "") + (selKey === c.n ? " sel" : "");
        if (c.d) {
          var p = sv("path", { d: c.d, cls: cls, tabindex: x ? "0" : null, role: x ? "button" : null, "aria-pressed": x ? String(selKey === c.n) : null, "aria-label": x ? c.n + ": " + x.n + " active assessment(s), highest priority " + lv(PN[x.max]).t : null });
          p.appendChild(sv("title", { text: c.n + (x ? ": " + x.n + " active assessment(s)" : "") }));
          if (x) { p.addEventListener("click", function () { onPick(c.n); }); p.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(c.n); } }); }
          s.appendChild(p);
        }
        if (x && (MAPMODE === "markers" || c.t)) marks.push([c, x]);
      });
      marks.sort(function (a, b) { return b[1].n - a[1].n; }).forEach(function (d) {
        var r = MAPMODE === "markers" ? 5 + Math.sqrt(d[1].n / maxN) * 11 : 5;
        var g = sv("circle", { cx: d[0].c[0], cy: d[0].c[1], r: r.toFixed(1), cls: "mk lv-" + K[d[1].max] + (selKey === d[0].n ? " sel" : ""), tabindex: MAPMODE === "markers" ? null : "0" });
        g.appendChild(sv("title", { text: d[0].n + ": " + d[1].n + " active assessment(s)" }));
        g.addEventListener("click", function () { onPick(d[0].n); });
        s.appendChild(g);
      });
      clear(el);
      el.appendChild(h("div", { cls: "wm-box" }, s));
      el.appendChild(h("div", { cls: "wm-legend" }, [h("span", { text: "Highest priority" }), chip("Low", "lv-low"), chip("Moderate", "lv-mod"), chip("High", "lv-high"), chip("Critical", "lv-crit"),
        MAPMODE === "markers" ? h("span", { cls: "muted", text: "· marker size = number of assessments" }) : chip("No active assessment", "lv-none")]));
      return m;
    });
  }

  /* ---------------- freshness ---------------- */
  function freshness() {
    var el = $("ws-fresh"); if (!el) return;
    Promise.all([D.status(), D.gi()]).then(function (r) {
      var st = r[0], gi = r[1], t = (PAGE === "home" || PAGE === "gi") ? (gi.last.last_verified || gi.last.generated_at) : st.lastSuccessAt;
      clear(el);
      el.appendChild(h("span", { cls: "fr-dot lv-" + (st.ok === false ? "crit" : "ok"), "aria-hidden": "true" }));
      el.appendChild(h("span", null, [h("strong", { text: st.ok === false ? "Update failed" : "Current" }), " · updated " + ago(t)]));
      el.appendChild(h("span", { cls: "muted", text: "Updates 7:00 AM and 7:00 PM ET" }));
    });
  }

  /* =====================================================================
     Page workspaces
     ===================================================================== */
  var P = {};
  var CATS = [["All", "All categories"], ["Military", "Military"], ["Geopolitical", "Geopolitical"], ["Cybersecurity", "Cybersecurity"], ["Critical Infrastructure", "Infrastructure"], ["Humanitarian", "Humanitarian"]];

  function isCat(e, cat) {
    if (cat === "All") return true;
    if (e.primary_category === cat || (e.secondary_categories || []).indexOf(cat) >= 0) return true;
    return cat === "Cybersecurity" && (e.threatwatch_cves || []).length > 0;
  }
  function byPri(a, b) { return (lv(b.priority).r - lv(a.priority).r) || String(b.last_substantive_update).localeCompare(String(a.last_substantive_update)); }
  function evTable(list) {
    if (!list.length) return null;
    return table(["Event", "Priority", "Evidence", "Region", "Updated"], list.slice().sort(byPri).map(function (e) {
      return { key: e.id, cells: [[h("a", { href: L.assessment(e.id), text: e.title }), e.summary ? h("span", { cls: "ax-sub clamp", text: e.summary }) : null], badge(e.priority), e.evidence_status || "Unknown", (e.regions || []).join(", ") || "Unknown", fmtDate(e.last_substantive_update)] };
    }));
  }
  function geoPage(detailed) {
    D.gi().then(function (gi) {
      catTabs("cat", CATS, "Category", "All");
      FB.appendChild(chips("view", [["all", "All developments"], ["priority", "Priority developments"]], "View"));
      if (detailed) FB.appendChild(chips("kind", [["all", "Events and signals"], ["events", "Active events"], ["signals", "Emerging signals"]], "Layer"));
      var all = gi.events.concat(gi.signals);
      function scope() {
        var cat = ctx.f.cat || "All", kind = ctx.f.kind || "all";
        return all.filter(function (e) {
          if (kind === "events" && gi.signals.indexOf(e) >= 0) return false;
          if (kind === "signals" && gi.events.indexOf(e) >= 0) return false;
          if (!isCat(e, cat)) return false;
          return ctx.f.view !== "priority" || eventMatch(e, "priority");
        });
      }
      function catName() { var c = ctx.f.cat || "All"; return c === "All" ? "" : (CATS.filter(function (x) { return x[0] === c; })[0] || [c, c])[1]; }
      var mapHost = h("div", { cls: "wm-host" }), listHost = h("div", { cls: "ws-sub" });
      function drawC() {
        head(CP, "Explore", detailed ? "Global event map" : "Interactive world map");
        CP.appendChild(mapHost); CP.appendChild(listHost);
        var ev = scope();
        worldMap(mapHost, ev, ctx.sel, function (k) { AX.ctx.set({ sel: ctx.sel === k ? null : k }); });
        clear(listHost);
        var pick = ctx.sel ? (byCountry(ev)[ctx.sel] || { ev: [] }).ev : ev;
        pick = pick.slice().sort(byPri);
        listHost.appendChild(h("h3", { cls: "ws-sub-h", text: ctx.sel ? "Events in " + ctx.sel : "Highest-priority events in view" }));
        listHost.appendChild(pick.length ? table(["Event", "Priority", "Evidence", "Region", "Updated"], pick.slice(0, detailed ? 12 : 6).map(function (e) {
          return { key: e.id, cells: [h("a", { href: L.assessment(e.id), text: e.title }), badge(e.priority), e.evidence_status || "Unknown", (e.regions || []).join(", ") || "Unknown", fmtDate(e.last_substantive_update)] };
        })) : empty("No active assessments in this category."));
      }
      function drawL() {
        var ev = scope(), sel = ctx.sel ? (byCountry(ev)[ctx.sel] || { ev: [] }).ev : null, base = sel || ev, cn = catName();
        head(LP, "Understand", sel ? ctx.sel + " assessment" : cn ? cn + " assessment" : ctx.f.view === "priority" ? "Priority developments" : (detailed ? "Global assessment" : "Situation overview"));
        if (!base.length) { LP.appendChild(empty("No active assessments match this view.")); return; }
        var top = base.slice().sort(byPri);
        var crit = top.filter(function (e) { return e.priority === "CRITICAL"; }).length, high = top.filter(function (e) { return e.priority === "HIGH"; }).length;
        var countries = {}; base.forEach(function (e) { (e.countries || []).forEach(function (c) { countries[c] = 1; }); });
        LP.appendChild(h("p", { cls: "as-lede" }, sel ?
          [h("strong", { text: base.length + " active assessment" + (base.length === 1 ? "" : "s") }), " name " + ctx.sel + ". Highest priority: " + lv(top[0].priority).t + "."] :
          ["AEGIS is tracking ", h("strong", { text: base.length + (cn ? " " + cn.toLowerCase() : "") + " events and signals" }), " across " + Object.keys(countries).length + " countries: " + crit + " critical, " + high + " high. " + base.filter(function (e) { return e.trend === "Escalating"; }).length + " are escalating."]));
        LP.appendChild(sec("Key developments", h("ul", { cls: "as-list" }, top.slice(0, detailed ? 5 : 3).map(function (e) { return h("li", null, [badge(e.priority), " ", h("a", { href: L.assessment(e.id), text: e.title })]); }))));
        var why = (top[0].priority_rationale || top[0].impact_assessment || "Not established.").replace(/^[A-Z]+:\s*/, "");
        LP.appendChild(sec("Why it matters", h("p", { text: why.charAt(0).toUpperCase() + why.slice(1) })));
        if (detailed) {
          var byReg = {}; base.forEach(function (e) { (e.regions || []).forEach(function (r) { (byReg[r] = byReg[r] || []).push(e); }); });
          LP.appendChild(sec("Regional intelligence", h("ul", { cls: "as-list" }, Object.keys(byReg).sort(function (a, b) { return byReg[b].length - byReg[a].length; }).map(function (r) {
            var t = byReg[r].slice().sort(function (a, b) { return lv(b.priority).r - lv(a.priority).r; })[0];
            return h("li", null, [h("strong", { text: r + " (" + byReg[r].length + "): " }), t.title]);
          }))));
          if (!cn) [["Geopolitical and military", ["Military", "Geopolitical"]], ["Cybersecurity", ["Cybersecurity"]], ["Infrastructure", ["Critical Infrastructure"]]].forEach(function (g) {
            var x = top.filter(function (e) { return g[1].indexOf(e.primary_category) >= 0; });
            LP.appendChild(sec(g[0], x.length ? h("p", { text: x.length + " event(s). Leading: " + x[0].title + "." }) : h("p", { cls: "muted", text: "No active assessment in this view." })));
          });
        }
        var sig = gi.signals.filter(function (e) { return base.indexOf(e) >= 0; });
        LP.appendChild(sec("Emerging concerns", sig.length ? h("ul", { cls: "as-list" }, sig.slice(0, 2).map(function (e) { return h("li", null, h("a", { href: L.assessment(e.id), text: e.title })); })) : h("p", { cls: "muted", text: "No emerging signals in this view." })));
        LP.appendChild(sec(detailed ? "Strategic outlook: what to watch" : "What to watch", h("ul", { cls: "as-list" }, (top[0].reassessment_triggers || []).slice(0, 3).map(function (t) { return h("li", { text: t }); }))));
      }
      function drawR() {
        var ev = scope(), sel = ctx.sel ? (byCountry(ev)[ctx.sel] || { ev: [] }).ev : null, base = sel || ev, cn = catName();
        head(RP, "Quantify", sel ? ctx.sel + " metrics" : cn ? cn + " metrics" : ctx.f.view === "priority" ? "Priority development metrics" : (detailed ? "Global threat statistics" : "Global security metrics"));
        var countries = {}; base.forEach(function (e) { (e.countries || []).forEach(function (c) { countries[c] = 1; }); });
        var ref = new Date(gi.last.generated_at || Date.now()).getTime();
        var tot = Math.max(1, base.length);
        var pr = count(base, function (e) { return lv(e.priority).t; });
        var scopeNote = sel ? "naming " + ctx.sel : (cn || "all categories");
        function show(fn, note) { return function (label) { drill(label + " · " + scopeNote, evTable(base.filter(fn)), note); }; }
        var esc = function (e) { return e.trend === "Escalating"; }, fresh = function (e) { return within(e.last_substantive_update || e.published_at, 24, ref); };
        RP.appendChild(stats([
          stat("Active events", base.length, scopeNote, null, null, show(function () { return true; })),
          stat("Critical priority", pr.Critical || 0, null, "crit", (pr.Critical || 0) / tot, show(function (e) { return e.priority === "CRITICAL"; })),
          stat("High priority", pr.High || 0, null, "high", (pr.High || 0) / tot, show(function (e) { return e.priority === "HIGH"; })),
          stat("Countries affected", Object.keys(countries).length, null, null, null, function (label) {
            var bc = {}; base.forEach(function (e) { (e.countries || []).forEach(function (c) { (bc[c] = bc[c] || []).push(e); }); });
            drill(label + " · " + scopeNote, drillList(Object.keys(bc).sort(function (a, b) { return bc[b].length - bc[a].length || a.localeCompare(b); }).map(function (c) {
              return h("details", { cls: "ws-dd" }, [h("summary", null, [h("strong", { text: c }), " · " + bc[c].length + " event" + (bc[c].length === 1 ? "" : "s")]), evTable(bc[c])]);
            }), 80), "Select a country to see its events.");
          }),
          stat("Escalating", base.filter(esc).length, "trend reported in the assessment", "high", base.filter(esc).length / tot, show(esc)),
          stat("New or updated, 24 h", base.filter(fresh).length, "against the reporting time", null, null, show(fresh))
        ]));
        RP.appendChild(sec("Priority distribution", bars(pr, { order: ["Critical", "High", "Moderate", "Low"], cls: function (k) { return { Critical: "crit", High: "high", Moderate: "mod", Low: "low" }[k] || "unk"; },
          pick: function (k) { drill(k + " priority · " + scopeNote, evTable(base.filter(function (e) { return lv(e.priority).t === k; }))); } })));
        RP.appendChild(sec("By region", bars(count(base, function (e) { return e.regions; }), { pick: function (k) { drill(k + " · " + scopeNote, evTable(base.filter(function (e) { return (e.regions || []).indexOf(k) >= 0; }))); } })));
        if (detailed) {
          RP.appendChild(sec("By category", bars(count(base, function (e) { return e.primary_category; }), { pick: function (k) { drill(k + " · " + scopeNote, evTable(base.filter(function (e) { return e.primary_category === k; }))); } })));
          RP.appendChild(sec("Evidence confidence", bars(count(base, function (e) { return e.evidence_status || "Unknown"; }), { pick: function (k) { drill("Evidence: " + k + " · " + scopeNote, evTable(base.filter(function (e) { return (e.evidence_status || "Unknown") === k; }))); } })));
          RP.appendChild(sec("Escalation trend", bars(count(base, function (e) { return e.trend || "Unknown"; }), { pick: function (k) { drill("Trend: " + k + " · " + scopeNote, evTable(base.filter(function (e) { return (e.trend || "Unknown") === k; }))); } })));
        }
        RP.appendChild(h("p", { cls: "ws-src", text: "Select any number or bar to read the records behind it." }));
      }
      AX.ctx.on(function () { drawL(); drawC(); drawR(); });
      drawL(); drawC(); drawR();
    });
  }
  P.home = function () { geoPage(false); };
  P.gi = function () { geoPage(true); };

  /* ---------------- Daily Brief ---------------- */
  P.brief = function () {
    Promise.all([D.latest(), D.sigCves(7), prepVuln(), AX.opt("threatwatch/data/cves/epss.json", { scores: {} })]).then(function (r) {
      var lt = r[0], list = r[1], epss = r[3].scores || {}, today = lt.edition, byId = {};
      (lt.cves || []).forEach(function (c) { byId[c.cve] = c; });
      catTabs("pri", [["all", "All priorities"], ["Emergency", "Act now"], ["Urgent", "High priority"], ["Routine", "Routine"]], "Priority");
      FB.appendChild(chips("win", [["7", "Last 7 editions"], ["1", "Today's edition"]], "Window"));
      function rows() {
        var m = vulnMatcher(ctx.persp);
        return list.filter(function (c) {
          if (ctx.f.win === "1" && c.edition !== today) return false;
          if (ctx.f.pri && ctx.f.pri !== "all" && c.priority !== ctx.f.pri) return false;
          var parts = (c.label || "").split(" ");
          return m(c.id, parts[0] || "", c.label || "");
        });
      }
      function drawC() {
        head(CP, "Explore", "Priority table");
        if (needGate(CP)) return;
        CP.appendChild(perspNote() || h("span"));
        var rs = rows();
        if (!rs.length) { CP.appendChild(empty("No prioritized vulnerabilities match this view.")); return; }
        CP.appendChild(table(["CVE", "Product", "Priority", "CVSS", "EPSS", "Exploitation", "Fix", "Edition", "Actions"], rs.map(function (c) {
          return { key: c.id, cells: [h("span", { cls: "mono", text: c.id }), c.label || "Unknown", badge(c.priority), c.cvss != null ? String(c.cvss) : "Unknown", pct(c.epss != null ? c.epss : (epss[c.id] || [])[0]),
            c.kev ? "Confirmed (CISA KEV)" : c.itw.length ? "Reported in the wild" : c.poc ? "Public PoC" : "Not confirmed", c.fix === true || c.fix === "available" ? "Available" : c.fix ? String(c.fix) : "Unknown",
            c.edition === today ? "Today" : fmtDate(c.edition), h("a", { cls: "ax-act sm", href: L.investigate(c.id, "brief"), text: "Investigate" })] };
        }), function (row) { AX.ctx.set({ sel: ctx.sel === row.key ? null : row.key }); }, ctx.sel));
        CP.appendChild(h("p", { cls: "ws-pg", text: "Select a row to update the assessment and metrics. The complete printable brief is in the Full daily brief tab." }));
      }
      function drawL() {
        head(LP, "Understand", ctx.sel ? ctx.sel : "Today's assessment");
        if (ctx.sel) { cveAssessment(LP, ctx.sel, byId[ctx.sel]); return; }
        LP.appendChild(h("p", { cls: "as-lede", text: (lt.executive && lt.executive.summary) || "Not established." }));
        LP.appendChild(sec("Immediate actions", (lt.actions || []).length ? h("ol", { cls: "as-list" }, lt.actions.slice(0, 5).map(function (a) { return h("li", null, [h("strong", { text: a.title }), h("span", { cls: "as-why", text: a.why })]); })) : h("p", { cls: "muted", text: "No immediate actions in this edition." })));
        LP.appendChild(sec("Changes since the last edition", h("ul", { cls: "as-list" }, (lt.changes || []).slice(0, 6).map(function (c) { return h("li", null, [h("span", { cls: "mono", text: c.cve }), " " + c.detail]); }))));
        var cov = lt.coverage || {};
        if ((cov.notCovered || []).length) LP.appendChild(sec("Not covered in this edition", h("ul", { cls: "as-list muted" }, cov.notCovered.map(function (t) { return h("li", { text: t }); }))));
      }
      function drawR() {
        head(RP, "Quantify", ctx.sel ? "Vulnerability metrics" : "Daily metrics");
        if (ctx.sel) { cveMetrics(RP, ctx.sel); return; }
        var c = (lt.executive && lt.executive.counts) || {}, rs = rows();
        var vend = {}; rs.forEach(function (x) { var v = (x.label || "").split(" ")[0]; if (v) (vend[v] = vend[v] || []).push(x); });
        var todays = list.filter(function (x) { return x.edition === today; });
        function cveRows(arr) {
          if (!arr.length) return null;
          return table(["CVE", "Product", "Priority", "Exploitation", "Edition"], arr.map(function (x) {
            return { key: x.id, cells: [h("span", { cls: "mono", text: x.id }), [h("span", { text: x.label || "Unknown" }), x.why ? h("span", { cls: "ax-sub clamp", text: x.why }) : null], badge(x.priority),
              x.kev ? "Confirmed (CISA KEV)" : x.itw.length ? "Reported in the wild" : x.poc ? "Public PoC" : "Not confirmed", x.edition === today ? "Today" : fmtDate(x.edition)] };
          }), function (row) { AX.ctx.set({ sel: row.key }); LP.scrollIntoView({ block: "nearest", behavior: "smooth" }); });
        }
        function show(arr, note) { return function (label) { drill(label, cveRows(arr), note || "Select a row for the full assessment."); }; }
        var confirmed = rs.filter(function (x) { return x.kev || x.itw.length; }), emerging = rs.filter(function (x) { return !x.kev && !x.itw.length && x.poc; });
        RP.appendChild(stats([
          stat("Newly prioritized CVEs", rs.length, ctx.f.win === "1" ? "today's edition" : "last 7 editions", null, null, show(rs)),
          stat("New CISA KEV entries", c.kevAdded, "this edition", "crit", null, show(todays.filter(function (x) { return x.kev && x.kevDate === today; }), "CVEs CISA added to KEV for this edition.")),
          stat("Act-now (emergency)", c.emergency, "confirmed exploitation + severe exposure", "crit", null, show(todays.filter(function (x) { return x.priority === "Emergency"; }))),
          stat("High priority (urgent)", c.urgent, null, "high", null, show(todays.filter(function (x) { return x.priority === "Urgent"; }))),
          stat("Confirmed exploitation", confirmed.length, "in the table", null, null, show(confirmed)),
          stat("Emerging (public PoC, not exploited)", emerging.length, null, "mod", null, show(emerging)),
          stat("Material changes", c.materialChanges, null, null, null, function (label) {
            drill(label, (lt.changes || []).length ? h("ul", { cls: "as-list" }, lt.changes.map(function (x) { return h("li", null, [h("span", { cls: "mono", text: x.cve }), " " + x.detail]); })) : null);
          }),
          stat("Affected vendors", Object.keys(vend).length, null, null, null, function (label) {
            drill(label, drillList(Object.keys(vend).sort(function (a, b) { return vend[b].length - vend[a].length || a.localeCompare(b); }).map(function (v) {
              return h("details", { cls: "ws-dd" }, [h("summary", null, [h("strong", { text: v }), " · " + vend[v].length + " CVE" + (vend[v].length === 1 ? "" : "s")]), cveRows(vend[v])]);
            }), 80));
          })
        ]));
        RP.appendChild(h("p", { cls: "ws-src", text: "Edition " + fmtDate(lt.edition) + " · " + (lt.updateSlot || "") + " ET update · sources: " + (lt.sources || []).map(function (s) { return s.name; }).join(", ") }));
      }
      AX.ctx.on(function () { drawL(); drawC(); drawR(); });
      drawL(); drawC(); drawR();
    });
  };

  /* shared CVE assessment / metrics (per-CVE record) */
  function cveAssessment(el, id, extra) {
    el.appendChild(h("p", { cls: "muted", text: "Loading " + id + "…" }));
    D.cve(id).then(function (r) {
      var keep = el.querySelector(".ws-ph"); clear(el); if (keep) el.appendChild(keep);
      if (!r) { el.appendChild(empty("No AEGIS record is stored for " + id + " yet.")); return; }
      var s = r.significance || {}, ex = r.exploitation || {};
      el.appendChild(h("p", { cls: "as-kick", text: (r.vendor || "Unknown vendor") + " · " + (r.product || "Unknown product") }));
      el.appendChild(h("p", { cls: "as-lede", text: (extra && extra.name) || r.title || r.description || "Description not established." }));
      el.appendChild(sec("Why it matters", h("p", { text: (extra && extra.why) || (s.tier ? "AEGIS significance " + s.tier + (s.trackingSignals && s.trackingSignals.length ? ", tracked for " + s.trackingSignals.join(", ") : "") + "." : "Significance not scored.") })));
      el.appendChild(sec("Exploitation evidence", h("p", { text: r.kev ? "Confirmed: listed in CISA KEV on " + r.kev.dateAdded + "." : ex.inTheWild ? "Reported in the wild by " + (ex.sources || []).map(function (x) { return x.source; }).join(", ") + "." : (r.pocs && r.pocs.count) ? "Public exploit code exists (" + r.pocs.count + "); exploitation not confirmed." : "Not confirmed." })));
      el.appendChild(sec("Recommended action", h("p", { text: (extra && extra.steps && extra.steps[0]) || (r.kev && r.kev.requiredAction) || "Confirm whether affected versions are deployed, then follow the vendor's guidance." })));
      el.appendChild(h("div", { cls: "ax-dacts" }, [h("a", { cls: "ax-act pri", href: L.validate(id), text: "Full record" }), h("a", { cls: "ax-act", href: L.investigate(id, PAGE), text: "Investigate" }), h("a", { cls: "ax-act", href: L.validate(id) + "#plan", text: "Validate exposure" }), AX.monBtn(id),
        h("button", { type: "button", cls: "ax-act", text: "Clear selection", on: { click: function () { AX.ctx.set({ sel: null }); } } })]));
    });
  }
  function cveMetrics(el, id) {
    Promise.all([D.cve(id), AX.opt("threatwatch/data/cves/epss.json", { scores: {} })]).then(function (r) {
      var c = r[0], e = (r[1].scores || {})[id] || [];
      if (!c) { el.appendChild(empty("Unknown: no stored record.")); return; }
      el.appendChild(stats([
        stat("AEGIS significance", c.significance && c.significance.tier ? c.significance.tier : null, c.significance && c.significance.finalScore != null ? "score " + c.significance.finalScore : null, lv({ Critical: "Emergency", High: "Urgent", Emerging: "Routine", Watch: "Monitor" }[c.significance && c.significance.tier]).k),
        stat("CVSS (technical severity)", c.cvss && c.cvss.score != null ? c.cvss.score + " " + (c.cvss.severity || "") : null),
        stat("EPSS (exploitation probability)", e[0] != null ? pct(e[0]) : null, e[1] != null ? "percentile " + pct(e[1]) : null),
        stat("CISA KEV", c.kev ? "Listed" : "Not listed", c.kev ? "due " + c.kev.dueDate : null, c.kev ? "crit" : null),
        stat("Public exploits / PoCs", c.pocs ? c.pocs.count : null),
        stat("Affected products", (c.affected || []).length || null),
        stat("Published", fmtDate(c.published)),
        stat("Last updated", c.lastModified ? fmtDate(c.lastModified) : null)
      ]));
    });
  }

  /* ---------------- Monthly Summary ----------------
     Category tabs (Cybersecurity by default). The strategic assessment summarises the last 30 days in two sections,
     United States and Global. The Cybersecurity tab is built on the curated cyber event log
     (global-intelligence/data/cyber-events.json): every event is marked Confirmed or Unconfirmed and cites its
     sources, so readers can weigh the evidence themselves. The CISA KEV month analysis follows below it. */
  var MCATS = [["Cybersecurity", "Cybersecurity"], ["Military", "Military"], ["Geopolitical", "Geopolitical"], ["Critical Infrastructure", "Infrastructure"], ["Humanitarian", "Humanitarian"], ["All", "All categories"]];
  function stPill(st, text) { return h("span", { cls: "ce-st ce-" + st, text: text || (st === "confirmed" ? "Confirmed" : "Unconfirmed") }); }
  P.monthly = function () {
    Promise.all([D.monthly(), D.gi(), AX.opt("global-intelligence/data/cyber-events.json", { events: [] })]).then(function (R) {
      var idx = R[0], gi = R[1], CE = R[2] || { events: [] };
      var months = idx.months || [];
      var def = (location.hash.match(/^#(\d{4}-\d{2})$/) || [])[1] || (months.filter(function (m) { return m.complete; })[0] || months[0] || {}).month;
      catTabs("cat", MCATS, "Category", "Cybersecurity");
      FB.appendChild(chips("month", months.slice(0, 6).map(function (m) { return [m.month, fmtDate(m.month + "-15").replace(/ \d+,/, "") + (m.complete ? "" : " (in progress)")]; }).sort(function (a, b) { return a[0] === def ? -1 : b[0] === def ? 1 : 0; }), "KEV month"));
      ctx.f.month = ctx.f.month || def;
      var cache = {};
      function month(m) { if (!cache[m]) cache[m] = AX.opt("threatwatch/data/monthly/" + m + ".json"); return cache[m]; }
      function prevOf(m) { var i = months.map(function (x) { return x.month; }).indexOf(m); return months[i + 1] && months[i + 1].month; }

      /* ---- the 30-day window and its items ---- */
      var now = new Date(), end = now.toISOString().slice(0, 10), start = new Date(now.getTime() - 30 * 864e5).toISOString().slice(0, 10);
      var winLabel = fmtDate(start) + " – " + fmtDate(end);
      var cyber = (CE.events || []).filter(function (e) { return e.date >= start && e.date <= end; }).map(function (e) {
        return { kind: "log", id: e.id, date: e.date, title: e.title, summary: e.summary, st: e.status, basis: e.status_basis, us: e.region === "US", sector: e.sector, type: e.type, actor: e.actor, countries: e.countries, sources: e.sources, cat: "Cybersecurity" };
      });
      var giAll = gi.events.concat(gi.signals).filter(function (e) {
        var d = String(e.event_date || "").slice(0, 10), u = String(e.last_substantive_update || e.published_at || "").slice(0, 10);
        return (d >= start && d <= end) || (u >= start && u <= end);
      }).map(function (e) {
        return { kind: "gi", id: e.id, date: String(e.last_substantive_update || e.event_date || "").slice(0, 10), title: e.title, summary: e.summary, st: e.evidence_status === "Confirmed" ? "confirmed" : "unconfirmed",
          evidence: e.evidence_status, basis: "AEGIS assessment, evidence: " + (e.evidence_status || "Unknown"), us: (e.countries || [])[0] === "United States", priority: e.priority, rec: e,
          countries: e.countries, cat: e.primary_category, cats: [e.primary_category].concat(e.secondary_categories || []), cves: (e.threatwatch_cves || []).length };
      });
      function items(cat) {
        if (cat === "Cybersecurity") return cyber.slice();
        var g = giAll.filter(function (x) { return cat === "All" || x.cats.indexOf(cat) >= 0; });
        return cat === "All" ? cyber.concat(g.filter(function (x) { return x.cats.indexOf("Cybersecurity") < 0 && !x.cves; })) : g;
      }
      function giCyber() { return giAll.filter(function (x) { return x.cats.indexOf("Cybersecurity") >= 0 || x.cves; }); }
      function byDate(a, b) { return String(b.date).localeCompare(String(a.date)) || String(a.title).localeCompare(String(b.title)); }
      function catLabel(c) { return (MCATS.filter(function (x) { return x[0] === c; })[0] || [c, c])[1]; }

      /* ---- one event, read in full ---- */
      function readEvent(x) {
        var kids = [
          h("div", { cls: "ce-meta" }, [stPill(x.st, x.kind === "gi" ? (x.evidence || "Unknown") : null), x.priority ? badge(x.priority) : null, h("span", { cls: "muted", text: fmtDate(x.date) + " · " + (x.us ? "United States" : "Global") + (x.countries && x.countries.length && x.countries.join() !== "United States" ? " · " + x.countries.join(", ") : "") })]),
          h("p", { cls: "ce-sum", text: x.summary || "No summary." }),
          h("dl", { cls: "ce-dl" }, [
            h("dt", { text: x.st === "confirmed" ? "Confirmed by" : "Status" }), h("dd", { text: x.basis || "Not stated" }),
            x.sector ? h("dt", { text: "Sector · type" }) : null, x.sector ? h("dd", { text: x.sector + " · " + x.type }) : null,
            x.actor ? h("dt", { text: "Actor" }) : null, x.actor ? h("dd", { text: x.actor }) : null
          ])
        ];
        if (x.sources) kids.push(h("div", { cls: "ce-src" }, [h("strong", { text: "Sources: " })].concat(x.sources.map(function (s2, i) { return h("span", null, [i ? " · " : "", h("a", { href: s2.url, rel: "noopener noreferrer", target: "_blank", text: s2.publisher, title: s2.title })]); }))));
        if (x.kind === "gi") kids.push(h("p", null, h("a", { cls: "ax-act sm", href: L.assessment(x.id), text: "Full AEGIS assessment" })));
        drill(x.title, h("div", { cls: "ce-read" }, kids), null, x.kind === "gi" ? "AEGIS assessment" : "Cyber event");
      }
      function evLink(x) { return h("a", { href: x.kind === "gi" ? L.assessment(x.id) : "#", role: x.kind === "gi" ? null : "button", cls: "linkish", text: x.title, on: { click: function (e) { if (e.metaKey || e.ctrlKey) return; e.preventDefault(); readEvent(x); } } }); }
      function evList(arr, max) {
        return h("ul", { cls: "as-list ce-list" }, arr.slice(0, max || arr.length).map(function (x) {
          return h("li", null, [h("span", { cls: "ce-d", text: fmtDate(x.date).replace(/, \d{4}$/, "") }), " ", stPill(x.st, x.kind === "gi" ? x.evidence : null), " ", evLink(x)]);
        }));
      }
      function evTableM(arr) {
        if (!arr.length) return null;
        return h("div", { cls: "ce-tbl" }, table(["Date", "Event", "Status", "Sector", "Sources"], arr.slice().sort(byDate).map(function (x) {
          return { key: x.id, cells: [h("span", { cls: "nowrap", text: fmtDate(x.date).replace(/, \d{4}$/, "") }), [evLink(x), h("span", { cls: "ax-sub clamp", text: x.summary || "" })],
            [stPill(x.st, x.kind === "gi" ? x.evidence : null), h("span", { cls: "ax-sub", text: x.us ? "United States" : "Global" })],
            x.sector ? [h("span", { text: x.sector }), h("span", { cls: "ax-sub", text: x.type })] : (x.cat || "Unknown"),
            x.sources ? h("span", { cls: "ce-srcs" }, x.sources.slice(0, 3).map(function (s2) { return h("a", { href: s2.url, rel: "noopener noreferrer", target: "_blank", text: s2.publisher, title: s2.title }); })) : h("a", { href: L.assessment(x.id), text: "Assessment" })] };
        }), function (row) { var x = arr.filter(function (y) { return y.id === row.key; })[0]; if (x) readEvent(x); }));
      }
      function showList(title, arr, note) { drill(title, evTableM(arr), note || "Select an event to read it in full, with its sources."); }
      function tally(arr, fn) { var o = count(arr, fn), k = Object.keys(o).sort(function (a, b) { return o[b] - o[a]; }); return k.slice(0, 3).map(function (x) { return x + " (" + o[x] + ")"; }).join(", "); }

      function draw() {
        var cat = ctx.f.cat || "Cybersecurity", m = ctx.f.month, pm = prevOf(m), its = items(cat).sort(byDate), cl = catLabel(cat);
        var us = its.filter(function (x) { return x.us; }), gl = its.filter(function (x) { return !x.us; });
        var conf = its.filter(function (x) { return x.st === "confirmed"; }), unc = its.filter(function (x) { return x.st !== "confirmed"; });
        var withKev = cat === "Cybersecurity" || cat === "All";
        Promise.all([withKev ? month(m) : Promise.resolve(null), withKev && pm ? month(pm) : Promise.resolve(null)]).then(function (r) {
          var cur = r[0], prev = r[1], pv = {};
          ((prev && prev.metrics) || []).forEach(function (x) { pv[x.id] = x.value; });
          var kevs = (cur && cur.events) || [];

          /* ---- left: strategic assessment, last 30 days, United States and Global ---- */
          head(LP, "Understand", "Strategic assessment · " + cl);
          LP.appendChild(h("p", { cls: "as-kick", text: "Last 30 days · " + winLabel }));
          if (!its.length) LP.appendChild(empty("No " + cl.toLowerCase() + " events recorded in the last 30 days."));
          else if (cat === "Cybersecurity") LP.appendChild(h("p", { cls: "as-lede" }, [h("strong", { text: its.length + " cyber events" }), " logged: " + conf.length + " confirmed by the affected organisation or an authority, " + unc.length + " unconfirmed (claimed by attackers or reported from unnamed sources). " + us.length + " in the United States, " + gl.length + " elsewhere. Most-reported sectors: " + tally(its, function (x) { return x.sector; }) + ". Most common types: " + tally(its, function (x) { return x.type; }) + "."]));
          else LP.appendChild(h("p", { cls: "as-lede" }, [h("strong", { text: its.length + (cat === "All" ? " events" : " " + cl.toLowerCase() + " events") }), " assessed or updated: " + conf.length + " with confirmed evidence, " + unc.length + " reported but not confirmed. " + us.length + " centred on the United States, " + gl.length + " elsewhere." + (cat === "All" ? " Includes " + cyber.length + " cyber events from the event log." : "")]));
          function region(title, arr, key) {
            var body = arr.length ? [evList(arr, 8), arr.length > 8 ? h("button", { type: "button", cls: "ax-act sm", text: "Show all " + arr.length, on: { click: function () { showList(title + " · " + cl + " · last 30 days", arr); } } }) : null] : [h("p", { cls: "muted", text: "No events recorded in this window." })];
            LP.appendChild(sec(title + " (" + arr.length + ")", h("div", null, body), "ce-reg ce-" + key));
          }
          region("United States", us, "us");
          region("Global", gl, "gl");
          if (cat === "Cybersecurity") {
            var gc = giCyber();
            if (gc.length) LP.appendChild(sec("In-depth AEGIS assessments", h("ul", { cls: "as-list" }, gc.sort(byDate).slice(0, 6).map(function (x) { return h("li", null, [badge(x.priority), " ", h("a", { href: L.assessment(x.id), text: x.title })]); }))));
            LP.appendChild(sec("How to read this", h("p", { cls: "muted", text: "Confirmed: acknowledged by the affected organisation, or by a government or regulatory authority. Unconfirmed: claimed by a threat actor, reported only from anonymous sources, or not yet acknowledged. Every event links its sources so you can judge for yourself." })));
          }
          if (withKev && cur) {
            var deltas = (cur.metrics || []).filter(function (x) { return pv[x.id] != null && typeof x.value === "number"; }).map(function (x) {
              var d = x.value - pv[x.id]; return h("li", null, [h("strong", { text: x.label + ": " }), x.value + " (" + (d > 0 ? "+" : "") + d + " vs " + pm + ")"]);
            });
            LP.appendChild(sec("Exploited vulnerabilities · " + fmtDate(m + "-15").replace(/ \d+,/, ""), deltas.length ? h("ul", { cls: "as-list" }, deltas) : h("p", { cls: "muted", text: "No previous month to compare." })));
          }

          /* ---- centre ---- */
          head(CP, "Explore", cat === "Cybersecurity" ? "Cyber events and trends" : cl + " events and trends");
          var local = { reg: "all", st: "all" };
          var logHost = h("div");
          function fbtn(key, val, text) { return h("button", { type: "button", cls: "fcb", "aria-pressed": String(local[key] === val), text: text, on: { click: function (e) { local[key] = val; e.currentTarget.parentNode.querySelectorAll(".fcb").forEach(function (b2) { b2.setAttribute("aria-pressed", String(b2 === e.currentTarget)); }); drawLog(); } } }); }
          function drawLog() {
            clear(logHost);
            var arr = its.filter(function (x) { return (local.reg === "all" || (local.reg === "us") === x.us) && (local.st === "all" || (local.st === "confirmed") === (x.st === "confirmed")); });
            logHost.appendChild(arr.length ? evTableM(arr) : empty("No events match these filters."));
          }
          CP.appendChild(h("h3", { cls: "ws-sub-h", text: (cat === "Cybersecurity" ? "Cyber event log" : cl + " events") + " · last 30 days (" + its.length + ")" }));
          CP.appendChild(h("div", { cls: "ce-filters" }, [
            h("div", { cls: "fc", role: "group", "aria-label": "Region" }, [h("span", { cls: "fc-l", text: "Region" }), fbtn("reg", "all", "All"), fbtn("reg", "us", "United States"), fbtn("reg", "gl", "Global")]),
            h("div", { cls: "fc", role: "group", "aria-label": "Status" }, [h("span", { cls: "fc-l", text: "Status" }), fbtn("st", "all", "All"), fbtn("st", "confirmed", "Confirmed"), fbtn("st", "unconfirmed", "Unconfirmed")])
          ]));
          CP.appendChild(logHost); drawLog();
          if (its.length) {
            var wk = {}; its.forEach(function (x) { var t = (new Date(x.date + "T12:00:00Z") - new Date(start + "T00:00:00Z")) / 864e5; var k = "Wk " + Math.min(5, Math.max(1, Math.ceil((t + 0.01) / 7))); wk[k] = (wk[k] || 0) + 1; });
            var wks = ["Wk 1", "Wk 2", "Wk 3", "Wk 4", "Wk 5"];
            CP.appendChild(h("div", { cls: "ch-grid" }, [
              h("figure", { cls: "ch" }, [h("figcaption", { text: "Events per week, last 30 days" }), AX.bars(wks.map(function (k) { return wk[k] || 0; }), wks, { label: "Events per week" })]),
              h("figure", { cls: "ch" }, [h("figcaption", { text: cat === "Cybersecurity" ? "Events by sector" : "Events by category" }), bars(count(its, function (x) { return cat === "Cybersecurity" ? x.sector : x.cat; }), { max: 8, pick: function (k) { showList(k + " · last 30 days", its.filter(function (x) { return (cat === "Cybersecurity" ? x.sector : x.cat) === k; })); } })])
            ]));
          }
          if (withKev && cur) {
            CP.appendChild(h("h3", { cls: "ws-sub-h ce-kevh", text: "Exploited vulnerabilities (CISA KEV) · " + fmtDate(m + "-15").replace(/ \d+,/, "") }));
            var g = h("div", { cls: "ch-grid" });
            var ms = months.slice().reverse();
            g.appendChild(h("figure", { cls: "ch" }, [h("figcaption", { text: "KEV additions by month" }), AX.bars(ms.map(function (x) { return x.kevAdded; }), ms.map(function (x) { return x.month.slice(5) + (x.complete ? "" : "*"); }), { label: "KEV additions by month", hiLast: true })]));
            var kw = {}; kevs.forEach(function (e) { var d = +e.date.slice(8); var k = "Wk " + Math.min(5, Math.ceil(d / 7)); kw[k] = (kw[k] || 0) + 1; });
            var kws = ["Wk 1", "Wk 2", "Wk 3", "Wk 4", "Wk 5"];
            g.appendChild(h("figure", { cls: "ch" }, [h("figcaption", { text: "KEV additions per week of the month" }), AX.bars(kws.map(function (k) { return kw[k] || 0; }), kws, { label: "KEV additions per week" })]));
            CP.appendChild(g);
            var vend = count(kevs, function (e) { return e.vendor; });
            CP.appendChild(h("div", { cls: "ch-grid" }, [h("figure", { cls: "ch" }, [h("figcaption", { text: "KEV vendor distribution" }), bars(vend, { max: 8, pick: function (k) { drill(k + " · KEV " + m, kevTable(kevs.filter(function (e) { return e.vendor === k; }))); } })]),
              h("figure", { cls: "ch" }, [h("figcaption", { text: "Known ransomware use" }), bars(count(kevs, rw), { pick: function (k) { drill("Ransomware use: " + k + " · KEV " + m, kevTable(kevs.filter(function (e) { return rw(e) === k; }))); } })])]));
            CP.appendChild(h("h3", { cls: "ws-sub-h", text: "Exploited vulnerabilities added in the month" }));
            CP.appendChild(kevTable(kevs.slice().reverse().slice(0, 25)) || empty("No KEV additions this month."));
          }

          /* ---- right: every number opens its records ---- */
          head(RP, "Quantify", cat === "Cybersecurity" ? "Cyber metrics · 30 days" : cl + " metrics · 30 days");
          function show(fn, t) { return function (label) { showList((t || label) + " · last 30 days", its.filter(fn)); }; }
          var T = function (k) { return function (x) { return x.type === k; }; }, S = function (k) { return function (x) { return x.sector === k; }; };
          var list = [
            stat(cat === "Cybersecurity" ? "Cyber events" : "Events", its.length, winLabel, null, null, show(function () { return true; })),
            stat("Confirmed", conf.length, "acknowledged by the victim or an authority", "ok", conf.length / Math.max(1, its.length), show(function (x) { return x.st === "confirmed"; })),
            stat("Unconfirmed", unc.length, "claims and unnamed-source reports", "mod", unc.length / Math.max(1, its.length), show(function (x) { return x.st !== "confirmed"; })),
            stat("United States", us.length, null, null, null, show(function (x) { return x.us; })),
            stat("Global", gl.length, "outside the US or multinational", null, null, show(function (x) { return !x.us; }))
          ];
          if (cat === "Cybersecurity") list = list.concat([
            stat("Ransomware", its.filter(T("Ransomware")).length, null, "crit", null, show(T("Ransomware"))),
            stat("Data breaches", its.filter(T("Data breach")).length, null, "high", null, show(T("Data breach"))),
            stat("Service outages", its.filter(T("Outage")).length, null, null, null, show(T("Outage"))),
            stat("Government and defence targets", its.filter(function (x) { return x.sector === "Government" || x.sector === "Defense & intelligence"; }).length, null, null, null, show(function (x) { return x.sector === "Government" || x.sector === "Defense & intelligence"; })),
            stat("Banking and finance targets", its.filter(S("Banking & finance")).length, null, null, null, show(S("Banking & finance"))),
            stat("Healthcare targets", its.filter(S("Healthcare")).length, null, null, null, show(S("Healthcare")))
          ]);
          else list.push(stat("Critical or high priority", its.filter(function (x) { return x.priority === "CRITICAL" || x.priority === "HIGH"; }).length, null, "high", null, show(function (x) { return x.priority === "CRITICAL" || x.priority === "HIGH"; })));
          RP.appendChild(stats(list));
          if (cat === "Cybersecurity" && its.length) RP.appendChild(sec("By type", bars(count(its, function (x) { return x.type; }), { pick: function (k) { showList(k + " · last 30 days", its.filter(T(k))); } })));
          if (withKev && cur) {
            RP.appendChild(sec("CISA KEV · " + fmtDate(m + "-15").replace(/ \d+,/, ""), stats((cur.metrics || []).slice(0, 9).map(function (x) {
              var d = pv[x.id] != null && typeof x.value === "number" ? x.value - pv[x.id] : null;
              return stat(x.label, x.value === null ? null : x.value, d != null ? (d > 0 ? "▲ " : d < 0 ? "▼ " : "") + Math.abs(d) + " vs previous month" : x.source, null, null, function (label) { kevDrill(x, label, kevs, m); });
            }))));
            RP.appendChild(h("p", { cls: "ws-src", text: "KEV: " + (cur.complete ? "final" : "in progress") + " · updated " + fmtDate(cur.updatedAt) }));
          }
          RP.appendChild(h("p", { cls: "ws-src", text: "Cyber event log updated " + fmtDate(CE.updated || CE.generated_at) + " · select any number or bar to read the records behind it." }));
        });
      }
      function rw(e) { return /^known$/i.test(e.ransomware) ? "Known" : e.ransomware === "unknown" || !e.ransomware ? "Unknown" : e.ransomware; }
      function kevTable(arr) {
        if (!arr.length) return null;
        return table(["CVE", "Vendor / product", "Added", "EPSS percentile", "Ransomware"], arr.map(function (e) {
          return { key: e.cve, cells: [h("a", { cls: "mono", href: L.validate(e.cve), text: e.cve }), [h("span", { text: e.vendor + " " + e.product }), e.concern ? h("span", { cls: "ax-sub clamp", text: e.concern }) : null], fmtDate(e.date), e.epssPercentile != null ? pct(e.epssPercentile) : "Unknown", rw(e)] };
        }));
      }
      function kevDrill(x, label, kevs, m) {
        var t = label + " · " + m;
        if (x.id === "vendors") {
          var v = {}; kevs.forEach(function (e) { (v[e.vendor] = v[e.vendor] || []).push(e); });
          drill(t, drillList(Object.keys(v).sort(function (a, b) { return v[b].length - v[a].length || a.localeCompare(b); }).map(function (k) {
            return h("details", { cls: "ws-dd" }, [h("summary", null, [h("strong", { text: k }), " · " + v[k].length + " KEV entr" + (v[k].length === 1 ? "y" : "ies")]), kevTable(v[k])]);
          }), 80), x.rule);
        } else if (x.id === "ransomware") drill(t, kevTable(kevs.filter(function (e) { return rw(e) === "Known"; })), x.rule);
        else if (x.id === "epss90") drill(t, kevTable(kevs.filter(function (e) { return e.epssPercentile != null && e.epssPercentile >= 0.9; })), x.rule);
        else drill(t, kevTable(kevs), x.rule);
      }
      AX.ctx.on(draw); draw();
    });
  };

  /* ---------------- Significant Vulnerabilities ---------------- */
  P.validate = function () {
    catTabs("tier", [["sig", "All significant"], ["Critical", "Critical"], ["High", "High"], ["Emerging", "Emerging"], ["exploited", "Exploited"], ["kev", "CISA KEV"]], "Show");
    FB.appendChild(searchBox("q", "Filter by CVE, vendor or product"));
    head(CP, "Explore", "Significant vulnerabilities"); CP.appendChild(h("p", { cls: "muted", text: "Loading the CVE catalog…" }));
    Promise.all([AX.json("threatwatch/data/cves/index.json"), AX.opt("threatwatch/data/cves/epss.json", { scores: {} }), prepVuln(), D.latest()]).then(function (r) {
      var F = {}; r[0].fields.forEach(function (f, i) { F[f] = i; });
      var items = r[0].items, epss = r[1].scores || {}, lt = r[3], shown = 50;
      var sig = items.filter(function (x) { return x[F.tier] === "Critical" || x[F.tier] === "High" || x[F.tier] === "Emerging"; });
      var rank = { Critical: 0, High: 1, Emerging: 2 };
      sig.sort(function (a, b) { return (rank[a[F.tier]] - rank[b[F.tier]]) || (b[F.kev] - a[F.kev]) || String(b[F.published]).localeCompare(String(a[F.published])); });
      function rows() {
        var t = ctx.f.tier || "sig", q = ctx.f.q || "", m = vulnMatcher(ctx.persp);
        return sig.filter(function (x) {
          if (t === "exploited" && !(x[F.kev] || x[F.itw])) return false;
          if (t === "kev" && !x[F.kev]) return false;
          if (rank[t] != null && x[F.tier] !== t) return false;
          if (q && (x[F.cve] + " " + x[F.vendor] + " " + x[F.product]).toLowerCase().indexOf(q) < 0) return false;
          return m(x[F.cve], x[F.vendor] || "", x[F.product] || "");
        });
      }
      var TIER = { Critical: "Emergency", High: "Urgent", Emerging: "Routine" };
      function drawC() {
        head(CP, "Explore", "Significant vulnerabilities");
        if (needGate(CP)) return;
        CP.appendChild(perspNote() || h("span"));
        var rs = rows();
        CP.appendChild(table(["CVE", "Vendor / Product", "Significance", "CVSS", "EPSS", "Exploitation", "KEV", "Fix", "Published", "Updated", "Investigate"], rs.slice(0, shown).map(function (x) {
          var id = x[F.cve], e = epss[id] || [];
          return { key: id, cells: [h("span", { cls: "mono", text: id }), [h("span", { text: x[F.vendor] || "Unknown vendor" }), h("span", { cls: "ax-sub", text: x[F.product] || "" })], badge(TIER[x[F.tier]], x[F.tier]),
            x[F.cvss] != null ? String(x[F.cvss]) : "Unknown", e[0] != null ? pct(e[0]) : "Unknown",
            x[F.kev] ? "Confirmed" : x[F.itw] ? "In the wild" : x[F.poc] ? "Public PoC" : "Not confirmed", x[F.kev] ? "Yes" : "No",
            x[F.fixRef] ? "Available" : "Unknown", fmtDate(x[F.published]), h("span", { cls: "muted", text: "In record" }),
            h("a", { cls: "ax-act sm", href: L.investigate(id, "validate"), text: "Investigate" })] };
        }), function (row) { AX.ctx.set({ sel: ctx.sel === row.key ? null : row.key }); document.getElementById("ws-l").scrollIntoView({ block: "nearest", behavior: "smooth" }); }, ctx.sel));
        CP.appendChild(pager(rs.length, Math.min(shown, rs.length), function () { shown += 50; drawC(); }));
      }
      function drawL() {
        head(LP, "Understand", ctx.sel || "Vulnerability assessment");
        if (ctx.sel) { cveAssessment(LP, ctx.sel); return; }
        var rs = rows(), crit = rs.filter(function (x) { return x[F.tier] === "Critical"; }), kev = rs.filter(function (x) { return x[F.kev]; });
        LP.appendChild(h("p", { cls: "as-lede" }, [h("strong", { text: num(rs.length) + " significant vulnerabilities" }), " in this view: " + num(crit.length) + " critical, " + num(kev.length) + " confirmed exploited (CISA KEV). The full catalog of " + num(items.length) + " CVEs is searchable in the Catalog search tab."]));
        LP.appendChild(sec("Immediate concerns", h("ul", { cls: "as-list" }, crit.slice(0, 4).map(function (x) { return h("li", null, [h("a", { href: "#", role: "button", cls: "linkish mono", text: x[F.cve], on: { click: function () { AX.ctx.set({ sel: x[F.cve] }); } } }), " " + (x[F.vendor] + " " + x[F.product]).trim()]); }))));
        var em = rs.filter(function (x) { return x[F.tier] === "Emerging" && x[F.poc]; }).slice(0, 3);
        LP.appendChild(sec("Emerging threats", em.length ? h("ul", { cls: "as-list" }, em.map(function (x) { return h("li", null, [h("span", { cls: "mono", text: x[F.cve] }), " " + (x[F.vendor] + " " + x[F.product]).trim() + ": public PoC, exploitation not confirmed"]); })) : h("p", { cls: "muted", text: "None in this view." })));
        LP.appendChild(sec("Why they matter", h("p", { text: "AEGIS significance combines confirmed exploitation, exploit availability, exposure and EPSS. It is kept separate from CVSS (technical severity) and EPSS (probability), so a high CVSS alone does not make a vulnerability significant." })));
        LP.appendChild(sec("Recommended actions", h("ol", { cls: "as-list" }, ((lt.actions || []).slice(0, 2).map(function (a) { return h("li", { text: a.title }); })).concat([h("li", { text: "Confirm exposure for every Critical entry using Exposure Validation (authorized systems only)." }), h("li", { text: "Use the tabs or the filter box to narrow this list to the vendors and products you run." })]))));
      }
      function drawR() {
        head(RP, "Quantify", ctx.sel ? "CVE metrics" : "Vulnerability statistics");
        if (ctx.sel) { cveMetrics(RP, ctx.sel); return; }
        var rs = rows(), t = Math.max(1, rs.length), c = function (fn) { return rs.filter(fn).length; };
        var vend = {}; rs.forEach(function (x) { if (x[F.vendor]) (vend[x[F.vendor]] = vend[x[F.vendor]] || []).push(x); });
        function cveRows(arr) {
          if (!arr.length) return null;
          return h("div", null, [arr.length > 100 ? h("p", { cls: "muted", text: "Showing the first 100 of " + num(arr.length) + ". Narrow the list with the tabs or the filter box." }) : null,
            table(["CVE", "Vendor / product", "Significance", "CVSS", "EPSS", "Exploitation"], arr.slice(0, 100).map(function (x) {
              var id = x[F.cve], e = epss[id] || [];
              return { key: id, cells: [h("span", { cls: "mono", text: id }), (x[F.vendor] || "Unknown") + " " + (x[F.product] || ""), badge(TIER[x[F.tier]], x[F.tier]), x[F.cvss] != null ? String(x[F.cvss]) : "Unknown", e[0] != null ? pct(e[0]) : "Unknown",
                x[F.kev] ? "Confirmed (KEV)" : x[F.itw] ? "In the wild" : x[F.poc] ? "Public PoC" : "Not confirmed"] };
            }), function (row) { AX.ctx.set({ sel: row.key }); LP.scrollIntoView({ block: "nearest", behavior: "smooth" }); })]);
        }
        function show(fn, note) { return function (label) { drill(label, cveRows(rs.filter(fn)), note || "Select a row for the full assessment."); }; }
        var T = function (n) { return function (x) { return x[F.tier] === n; }; };
        var newKev = lt.executive && lt.executive.counts ? lt.executive.counts.kevAdded : null, ed = lt.edition;
        RP.appendChild(stats([
          stat("Significant CVEs", rs.length, "of " + num(items.length) + " in the catalog", null, null, show(function () { return true; })),
          stat("Critical", c(T("Critical")), null, "crit", c(T("Critical")) / t, show(T("Critical"))),
          stat("High", c(T("High")), null, "high", c(T("High")) / t, show(T("High"))),
          stat("Emerging", c(T("Emerging")), null, "mod", c(T("Emerging")) / t, show(T("Emerging"))),
          stat("Exploited (KEV or in the wild)", c(function (x) { return x[F.kev] || x[F.itw]; }), null, "crit", null, show(function (x) { return x[F.kev] || x[F.itw]; })),
          stat("New KEV, this edition", newKev, null, null, null, function (label) {
            var kl = lt.kevLatest || {}, ids = {}; (kl.items || []).forEach(function (k) { ids[k.cve] = 1; });
            drill(label, newKev ? cveRows(sig.filter(function (x) { return ids[x[F.cve]]; })) : null,
              newKev ? "CVEs CISA added to KEV for the " + fmtDate(ed) + " edition." : "CISA added no CVEs to KEV since the previous edition. Its latest addition (" + fmtDate(kl.date) + "): " + (kl.items || []).map(function (k) { return k.cve + " " + k.vendor + " " + k.product; }).join("; ") + ".");
          }),
          stat("Public PoC", c(function (x) { return x[F.poc]; }), null, null, null, show(function (x) { return x[F.poc]; })),
          stat("Affected vendors", Object.keys(vend).length, null, null, null, function (label) {
            drill(label, drillList(Object.keys(vend).sort(function (a, b) { return vend[b].length - vend[a].length || a.localeCompare(b); }).map(function (v) {
              return h("details", { cls: "ws-dd" }, [h("summary", null, [h("strong", { text: v }), " · " + num(vend[v].length) + " CVE" + (vend[v].length === 1 ? "" : "s")]), cveRows(vend[v])]);
            }), 100), "Vendors ranked by significant CVEs. Open one to list them.");
          }),
          stat("Fix reference available", c(function (x) { return x[F.fixRef]; }), "vendor-confirmed fix linked", "ok", c(function (x) { return x[F.fixRef]; }) / t, show(function (x) { return x[F.fixRef]; }))
        ]));
        RP.appendChild(h("p", { cls: "ws-src", text: "CVE catalog generated " + fmtDate(r[0].generatedAt) + " · EPSS " + (r[1].date || "unknown date") }));
      }
      AX.ctx.on(function (c, p) { if (!("sel" in p) || "f" in p || "persp" in p) shown = 50; drawL(); drawC(); drawR(); });
      drawL(); drawC(); drawR();
    }).catch(function () { clear(CP); CP.appendChild(empty("The CVE catalog could not be loaded.")); });
  };

  /* ---------------- Advisory Explorer ---------------- */
  P.advisories = function () {
    catTabs("sev", [["all", "All advisories"], ["cve", "With CVEs"], ["sig", "Linked to significant CVEs"]], "Show");
    FB.appendChild(searchBox("q", "Filter by vendor, title or CVE"));
    head(CP, "Explore", "Advisory table"); CP.appendChild(h("p", { cls: "muted", text: "Loading recent advisories…" }));
    Promise.all([AX.json("threatwatch/data/advisories/updates.json"), AX.opt("threatwatch/data/advisories/sources.json", {}), AX.opt("threatwatch/data/cves/tracked.json", { cves: {} }), prepVuln()]).then(function (r) {
      var src = r[1], tr = r[2].cves || {}, shown = 50, srcs = src.sources || {}, nowIso = new Date().toISOString();
      function when(a) { var u = a.updated && a.updated <= nowIso ? a.updated : null; return u || a.released || a.seen || ""; }
      var TR = { C: 0, H: 1, E: 2 };
      var items = (r[0].items || []).slice().sort(function (a, b) { var x = tierOf(a), y = tierOf(b); return ((x ? TR[x] : 3) - (y ? TR[y] : 3)) || String(when(b)).localeCompare(String(when(a))); });
      function tierOf(a) { var best = null; (a.cves || []).forEach(function (c) { var t = tr[c]; if (t === "C" || (t === "H" && best !== "C") || (t === "E" && !best)) best = t; }); return best; }
      var TN = { C: ["Critical", "Emergency"], H: ["High", "Urgent"], E: ["Emerging", "Routine"] };
      function rows() {
        var m = vulnMatcher(ctx.persp), q = ctx.f.q || "", s = ctx.f.sev || "all";
        return items.filter(function (a) {
          if (s === "cve" && !(a.cves || []).length) return false;
          if (s === "sig" && !tierOf(a)) return false;
          if (q && ((a.vendor || "") + " " + a.title + " " + (a.cves || []).join(" ") + " " + a.id).toLowerCase().indexOf(q) < 0) return false;
          return m((a.cves || [])[0] || a.id, a.vendor || "", (a.products || []).join(" ") + " " + a.title);
        });
      }
      var sel = function () { return items.filter(function (a) { return a.id === ctx.sel; })[0]; };
      function drawC() {
        head(CP, "Explore", "Advisory table");
        if (needGate(CP)) return;
        CP.appendChild(perspNote() || h("span"));
        var rs = rows();
        CP.appendChild(table(["Advisory", "Vendor", "Source", "Severity", "CVEs", "AEGIS significance", "Updated"], rs.slice(0, shown).map(function (a) {
          var t = tierOf(a);
          return { key: a.id, cells: [[h("span", { cls: "mono", text: a.id }), h("span", { cls: "ax-sub clamp", text: a.title })], a.vendor || "Unknown", (srcs[a.src] && srcs[a.src].label) || a.src, a.sev ? a.sev.charAt(0) + a.sev.slice(1).toLowerCase() : "Unknown",
            (a.cves || []).length ? h("span", null, a.cves.slice(0, 2).map(function (c) { return h("span", { cls: "mono nowrap blk", text: c }); }).concat(a.cves.length > 2 ? [h("span", { cls: "muted", text: "+" + (a.cves.length - 2) + " more" })] : [])) : "None listed",
            t ? badge(TN[t][1], TN[t][0]) : h("span", { cls: "muted", text: "Not tracked" }), h("span", { cls: "nowrap", text: when(a) ? fmtDate(when(a).slice(0, 10)) : "Unknown" })] };
        }), function (row) { AX.ctx.set({ sel: ctx.sel === row.key ? null : row.key }); }, ctx.sel));
        CP.appendChild(pager(rs.length, Math.min(shown, rs.length), function () { shown += 50; drawC(); }));
      }
      function drawL() {
        var a = ctx.sel && sel();
        head(LP, "Understand", a ? a.id : "Significant advisories");
        if (a) {
          LP.appendChild(h("p", { cls: "as-kick", text: (a.vendor || "Unknown vendor") + " · " + ((srcs[a.src] && srcs[a.src].label) || a.src) }));
          LP.appendChild(h("p", { cls: "as-lede", text: a.title }));
          LP.appendChild(sec("Affected products", h("p", { text: (a.products || []).join(", ") || "Not listed" })));
          LP.appendChild(sec("Linked vulnerabilities", (a.cves || []).length ? h("ul", { cls: "as-list" }, a.cves.slice(0, 8).map(function (c) { return h("li", null, [h("a", { href: "#", role: "button", cls: "linkish mono", text: c, on: { click: function () { location.href = L.validate(c); } } }), tr[c] ? " · AEGIS " + TN[tr[c]] [0] : ""]); })) : h("p", { cls: "muted", text: "No CVE listed." })));
          LP.appendChild(sec("Fix", h("p", { text: a.fix ? String(a.fix) : "Unknown: see the advisory." })));
          LP.appendChild(h("div", { cls: "ax-dacts" }, [a.url ? h("a", { cls: "ax-act pri", href: a.url, rel: "noopener noreferrer", target: "_blank", text: "Open advisory" }) : null, (a.cves || [])[0] ? h("a", { cls: "ax-act", href: L.investigate(a.cves[0], "advisories"), text: "Investigate" }) : null,
            h("button", { type: "button", cls: "ax-act", text: "Clear selection", on: { click: function () { AX.ctx.set({ sel: null }); } } })]));
          return;
        }
        var sig = rows().filter(function (x) { return tierOf(x) === "C"; }).slice(0, 5);
        LP.appendChild(h("p", { cls: "as-lede", text: "Vendor and distribution advisories collected from " + Object.keys(srcs).length + " sources since " + fmtDate(r[0].sinceDay) + ". Advisories that fix a Critical-significance CVE come first in priority." }));
        LP.appendChild(sec("Linked to critical vulnerabilities", sig.length ? h("ul", { cls: "as-list" }, sig.map(function (x) { return h("li", null, [h("a", { href: "#", role: "button", cls: "linkish", text: x.vendor + ": " + x.title.slice(0, 90), on: { click: function () { AX.ctx.set({ sel: x.id }); } } })]); })) : h("p", { cls: "muted", text: "None in this view." })));
        LP.appendChild(sec("How to use this", h("p", { text: "Select an advisory to see its products, linked CVEs and fix. The full historical archive (" + num(src.total) + " advisories) and source health are in the Archive search tab." })));
      }
      function drawR() {
        head(RP, "Quantify", "Advisory statistics");
        var rs = rows(), t = Math.max(1, rs.length);
        var ok = Object.keys(srcs).filter(function (k) { return srcs[k].ok; }).length, bad = Object.keys(srcs).filter(function (k) { return srcs[k].ok === false; }).length;
        var withCve = rs.filter(function (a) { return (a.cves || []).length; }).length, sigN = rs.filter(function (a) { return tierOf(a); }).length;
        function advRows(arr) {
          if (!arr.length) return null;
          return h("div", null, [arr.length > 100 ? h("p", { cls: "muted", text: "Showing the first 100 of " + num(arr.length) + "." }) : null,
            table(["Advisory", "Vendor", "CVEs", "Updated"], arr.slice(0, 100).map(function (a) {
              return { key: a.id, cells: [[h("span", { cls: "mono", text: a.id }), h("span", { cls: "ax-sub clamp", text: a.title })], a.vendor || "Unknown", (a.cves || []).slice(0, 3).join(", ") || "None listed", when(a) ? fmtDate(when(a).slice(0, 10)) : "Unknown"] };
            }), function (row) { AX.ctx.set({ sel: row.key }); LP.scrollIntoView({ block: "nearest", behavior: "smooth" }); })]);
        }
        function show(fn) { return function (label) { drill(label, advRows(rs.filter(fn)), "Select an advisory for its products, linked CVEs and fix."); }; }
        var srcList = function (label, want) {
          var ks = Object.keys(srcs).filter(function (k) { return want == null || srcs[k].ok === want; });
          drill(label, ks.length ? table(["Source", "Status", "Detail"], ks.map(function (k) { var x = srcs[k]; return { key: k, cells: [x.label || k, x.ok ? "Healthy" : x.ok === false ? "Failing" : "Unknown", x.error || x.note || (x.recordsThisRun != null ? num(x.recordsThisRun) + " records this run" : "")] }; })) : null);
        };
        RP.appendChild(stats([
          stat("Advisories in view", rs.length, "updated since " + fmtDate(r[0].sinceDay), null, null, show(function () { return true; })),
          stat("With CVE references", withCve, null, null, withCve / t, show(function (a) { return (a.cves || []).length; })),
          stat("Linked to significant CVEs", sigN, null, "high", sigN / t, show(function (a) { return tierOf(a); })),
          stat("Archive total", src.total, "all stored advisories", null, null, function (label) { drill(label, h("p", null, ["The full archive is searchable in the ", h("a", { href: "#", role: "button", cls: "linkish", text: "Archive search tab", on: { click: function () { var tb = document.querySelector('.ws-tab:not([data-pane="ws-c"])'); if (tb) tb.click(); } } }), "."])); }),
          stat("Added in the last run", src.added, null, null, null, function (label) {
            var day = String(src.generatedAt || "").slice(0, 10);
            drill(label, advRows(rs.filter(function (a) { return a.seen === day; })), num(src.added) + " advisories were new to the archive in the last run (" + fmtDate(day) + "). Listed: advisories in this view first seen that day.");
          }),
          stat("Sources healthy", ok, bad ? bad + " failing" : "none failing", bad ? "high" : "ok", null, function (label) { srcList(label, null); })
        ]));
        RP.appendChild(sec("Top vendors in view", bars(count(rs, function (a) { return a.vendor; }), { max: 6, pick: function (k) { drill(k + " advisories", advRows(rs.filter(function (a) { return a.vendor === k; })), "Select an advisory for its products, linked CVEs and fix."); } })));
      }
      AX.ctx.on(function (c, p) { if ("f" in p || "persp" in p) shown = 50; drawL(); drawC(); drawR(); });
      drawL(); drawC(); drawR();
    });
  };

  /* ---------------- Monitoring Center (Alerts) ---------------- */
  P.alerts = function () {
    catTabs("lvl", [["all", "All priorities"], ["critical", "Act now"], ["high", "Review today"], ["medium", "Monitoring"]], "Priority");
    FB.appendChild(chips("kind", [["all", "All changes"], ["exploitation", "New exploitation"], ["kev_added", "New KEV"], ["poc_first", "Public PoC"], ["advisory_new", "New advisories"], ["advisory_revised", "Revised advisories"], ["epss_jump", "EPSS changes"]], "Change"));
    Promise.all([D.alerts(), D.watch(), prepVuln()]).then(function (r) {
      var evs = (r[0].events || []).slice().sort(function (a, b) { return String(b.ts).localeCompare(String(a.ts)); }), ws = r[1].summary || [], shown = 50;
      function rows() {
        var p = profile(), w = watchlist(), key = ctx.persp, sc = key === "sector" ? sectorCves(p.sectors) : null;
        var terms = w.terms.map(function (t) { return t.toLowerCase(); });
        return evs.filter(function (e) {
          if (ctx.f.lvl && ctx.f.lvl !== "all" && e.level !== ctx.f.lvl) return false;
          if (ctx.f.kind && ctx.f.kind !== "all" && e.kind !== ctx.f.kind) return false;
          if (key === "techs") return p.techs.indexOf(e.watch) >= 0;
          if (key === "sector") return (e.cves || []).some(function (c) { return sc[c]; });
          if (key === "watchlist") return w.areas.indexOf(e.watch) >= 0 || terms.some(function (t) { return (e.title + " " + (e.cves || []).join(" ")).toLowerCase().indexOf(t) >= 0; });
          return true;
        });
      }
      var cur = function () { return evs.filter(function (e) { return e.id === ctx.sel; })[0]; };
      function drawC() {
        head(CP, "Explore", "Intelligence alerts");
        if (needGate(CP)) return;
        CP.appendChild(perspNote() || h("span"));
        var rs = rows();
        CP.appendChild(table(["Date", "Alert", "Technology area", "Priority", "Actions"], rs.slice(0, shown).map(function (e) {
          return { key: e.id, cells: [h("span", { cls: "nowrap", text: fmtDate(e.ts) }), [h("span", { text: e.title }), h("span", { cls: "ax-sub", text: (e.kind || "").replace(/_/g, " ") })], e.watchName || e.watch, badge(e.level),
            h("span", { cls: "nowrap" }, [h("button", { type: "button", cls: "ax-act sm", text: "Details", on: { click: function () { AX.ctx.set({ sel: e.id }); } } }), (e.cves || [])[0] ? h("a", { cls: "ax-act sm", href: L.investigate(e.cves[0], "alerts"), text: "Investigate" }) : null])] };
        }), function (row) { AX.ctx.set({ sel: ctx.sel === row.key ? null : row.key }); }, ctx.sel));
        CP.appendChild(pager(rs.length, Math.min(shown, rs.length), function () { shown += 50; drawC(); }));
      }
      function drawL() {
        var e = ctx.sel && cur();
        head(LP, "Understand", e ? "Change assessment" : "Changes and urgent actions");
        if (e) {
          LP.appendChild(h("div", { cls: "ax-ev-meta" }, [badge(e.level), chip(e.watchName || e.watch), h("span", { cls: "muted", text: ago(e.ts) })]));
          LP.appendChild(h("p", { cls: "as-lede", text: e.title }));
          LP.appendChild(sec("What changed", h("p", { text: e.detail || "Not established." })));
          LP.appendChild(sec("What to do", h("p", { text: e.plain || "Review the linked records." })));
          if ((e.cves || []).length) LP.appendChild(sec("Linked vulnerabilities", h("p", null, e.cves.map(function (c) { return h("a", { cls: "ax-act sm", href: L.validate(c), text: c }); }))));
          LP.appendChild(h("div", { cls: "ax-dacts" }, [(e.links || [])[0] ? h("a", { cls: "ax-act pri", href: (e.links[0].url || e.links[0]), rel: "noopener noreferrer", target: "_blank", text: "View source" }) : null, (e.cves || [])[0] ? h("a", { cls: "ax-act", href: L.investigate(e.cves[0], "alerts"), text: "Investigate" }) : null,
            h("button", { type: "button", cls: "ax-act", text: "Clear selection", on: { click: function () { AX.ctx.set({ sel: null }); } } })]));
          return;
        }
        var rs = rows(), seenT = {}, uniq = rs.filter(function (x) { if (seenT[x.title]) return false; seenT[x.title] = 1; return true; });
        var crit = uniq.filter(function (x) { return x.level === "critical"; }), high = uniq.filter(function (x) { return x.level === "high"; });
        LP.appendChild(sec("Act now", crit.length ? h("ul", { cls: "as-list" }, crit.slice(0, 4).map(function (x) { return h("li", null, [h("a", { href: "#", role: "button", cls: "linkish", text: x.title, on: { click: function () { AX.ctx.set({ sel: x.id }); } } }), x.plain ? h("span", { cls: "as-why", text: x.plain }) : null]); })) : h("p", { cls: "muted", text: "Nothing requires immediate action in this view." }), "lv-crit"));
        LP.appendChild(sec("Review today", high.length ? h("ul", { cls: "as-list" }, high.slice(0, 3).map(function (x) { return h("li", null, h("a", { href: "#", role: "button", cls: "linkish", text: x.title, on: { click: function () { AX.ctx.set({ sel: x.id }); } } })); })) : h("p", { cls: "muted", text: "None." }), "lv-high"));
        var red = ws.filter(function (x) { return x.status === "red"; });
        LP.appendChild(sec("Technology areas needing action", red.length ? h("ul", { cls: "as-list" }, red.map(function (x) { return h("li", null, [h("strong", { text: x.name + ": " }), x.headline || ""]); })) : h("p", { cls: "muted", text: "None." })));
        var w = watchlist();
        LP.appendChild(sec("Watchlist concerns", (w.areas.length || w.terms.length) ? h("p", { text: evs.filter(function (x) { return w.areas.indexOf(x.watch) >= 0; }).length + " alerts match your watched areas." }) : h("p", { cls: "muted" }, ["Your watchlist is empty. ", h("a", { href: "#my-title", text: "Build it in the watchlist tab" }), "."])));
      }
      function drawR() {
        head(RP, "Quantify", "Alert statistics");
        var rs = rows(), k = function (x) { return rs.filter(function (e) { return e.kind === x; }).length; }, l = function (x) { return rs.filter(function (e) { return e.level === x; }).length; };
        var w = watchlist();
        function alRows(arr) {
          if (!arr.length) return null;
          return h("div", null, [arr.length > 100 ? h("p", { cls: "muted", text: "Showing the newest 100 of " + num(arr.length) + "." }) : null,
            table(["Date", "Alert", "Technology area", "Priority"], arr.slice(0, 100).map(function (e) {
              return { key: e.id, cells: [h("span", { cls: "nowrap", text: fmtDate(e.ts) }), [h("span", { text: e.title }), e.plain ? h("span", { cls: "ax-sub clamp", text: e.plain }) : null], e.watchName || e.watch || "Unknown", badge(e.level)] };
            }), function (row) { AX.ctx.set({ sel: row.key }); LP.scrollIntoView({ block: "nearest", behavior: "smooth" }); })]);
        }
        function show(fn) { return function (label) { drill(label, alRows(rs.filter(fn)), "Select an alert for what changed and what to do."); }; }
        var K = function (x) { return function (e) { return e.kind === x; }; }, Lv = function (x) { return function (e) { return e.level === x; }; };
        var wOn = w.areas.length || w.terms.length, wm = function (x) { return w.areas.indexOf(x.watch) >= 0; };
        var red = ws.filter(function (x) { return x.status === "red"; });
        RP.appendChild(stats([
          stat("Total alerts", rs.length, "since " + fmtDate((evs[evs.length - 1] || {}).ts), null, null, show(function () { return true; })),
          stat("Act now", l("critical"), null, "crit", l("critical") / Math.max(1, rs.length), show(Lv("critical"))),
          stat("Review today", l("high"), null, "high", l("high") / Math.max(1, rs.length), show(Lv("high"))),
          stat("Monitoring / routine", l("medium") + l("info"), null, "mod", null, show(function (e) { return e.level === "medium" || e.level === "info"; })),
          stat("New exploitation", k("exploitation"), null, "crit", null, show(K("exploitation"))),
          stat("New KEV", k("kev_added"), null, "crit", null, show(K("kev_added"))),
          stat("First public PoC", k("poc_first"), null, null, null, show(K("poc_first"))),
          stat("New advisories", k("advisory_new"), k("advisory_revised") + " revised", null, null, show(function (e) { return e.kind === "advisory_new" || e.kind === "advisory_revised"; })),
          stat("EPSS changes", k("epss_jump"), null, null, null, show(K("epss_jump"))),
          stat("Watchlist matches", wOn ? evs.filter(wm).length : null, wOn ? null : "watchlist not set", null, null, function (label) { drill(label, alRows(evs.filter(wm))); }),
          stat("Technology areas: act now", red.length, "of " + ws.length + " watched", "crit", null, function (label) {
            drill(label, red.length ? h("ul", { cls: "as-list" }, red.map(function (x) { return h("li", null, [h("strong", { text: x.name + ": " }), x.headline || ""]); })) : null);
          })
        ]));
      }
      AX.ctx.on(function (c, p) { if ("f" in p || "persp" in p) shown = 50; drawL(); drawC(); drawR(); });
      drawL(); drawC(); drawR();
    });
  };

  /* ---------------- Investigation Center (Threat Map + Threat Actors + Threat Hunting) ---------------- */
  P.map = function () {
    var tools = $("ws-c-tools"), wrap = host;
    var fit = h("button", { type: "button", cls: "ax-act sm", "aria-pressed": "true", text: "Actual size" });
    host.classList.add("graph-fit");
    fit.addEventListener("click", function () { var on = host.classList.toggle("graph-fit"); fit.setAttribute("aria-pressed", String(on)); fit.textContent = on ? "Actual size" : "Fit to width"; });
    var exp = h("button", { type: "button", cls: "ax-act sm", "aria-pressed": "false", text: "Hide details panel" });
    exp.addEventListener("click", function () { var on = wrap.classList.toggle("ws-expanded"); exp.setAttribute("aria-pressed", String(on)); exp.textContent = on ? "Show details panel" : "Hide details panel"; window.dispatchEvent(new Event("resize")); });
    if (tools) { tools.appendChild(fit); tools.appendChild(exp); }
    /* actors tab drives the graph filter: select an actor, the graph narrows to it */
    document.addEventListener("click", function (e) {
      var a = e.target.closest && e.target.closest(".ws-pane .ax-actor-n");
      if (!a || e.metaKey || e.ctrlKey) return;
      e.preventDefault();
      var q = $("f-q"); if (!q) return;
      q.value = a.textContent.trim();
      ["input", "change", "search"].forEach(function (t) { q.dispatchEvent(new Event(t, { bubbles: true })); });
      AX.showPane("ws-c");
    });
    var stages = [["Events", "alerts.html#al-events"], ["Actors and campaigns", "#ws-p-actors"], ["Vulnerabilities", "validate.html"], ["Techniques", "#hunt-search"], ["Detection", "#hunt-search"], ["Threat hunt", "#hunt-search"], ["Validate", "validate.html#plan"], ["Remediate", "advisories.html"], ["Monitor", "alerts.html#my-title"]];
    var below = $("ws-below");
    if (below) below.appendChild(h("nav", { cls: "stg", "aria-label": "Investigation path" }, [h("h2", { cls: "stg-h", text: "Investigation path" }), h("ol", null, stages.map(function (s, i) {
      return h("li", null, h("a", { href: s[1] }, [h("span", { cls: "stg-n", text: String(i + 1).padStart(2, "0") }), h("span", { text: s[0] })]));
    }))]));
  };

  /* ---------------- tabs inside the centre panel (one screen per page) ---------------- */
  var cwrap = $("ws-cwrap");
  function showPane(id, focus) {
    if (!cwrap) return;
    var found = false;
    cwrap.querySelectorAll(".ws-pane").forEach(function (p) { var on = p.id === id; if (on) found = true; p.hidden = !on; });
    if (!found) return;
    cwrap.querySelectorAll(".ws-tab").forEach(function (t) { var on = t.getAttribute("data-pane") === id; t.setAttribute("aria-selected", String(on)); t.tabIndex = on ? 0 : -1; if (on && focus) t.focus(); });
    window.dispatchEvent(new Event("resize"));
  }
  AX.showPane = showPane;
  if (cwrap) {
    var tabs = cwrap.querySelectorAll(".ws-tab");
    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { showPane(t.getAttribute("data-pane")); });
      t.addEventListener("keydown", function (e) {
        var d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0; if (!d) return;
        e.preventDefault(); var n = tabs[(i + d + tabs.length) % tabs.length]; showPane(n.getAttribute("data-pane"), true);
      });
    });
    function fromHash() {
      var id = location.hash.slice(1); if (!id) return;
      var el = document.getElementById(id); if (!el) return;
      var pane = el.classList && el.classList.contains("ws-pane") ? el : el.closest && el.closest(".ws-pane");
      if (pane) { showPane(pane.id); if (el !== pane) setTimeout(function () { el.scrollIntoView({ block: "start" }); if (el.tagName === "DETAILS") el.open = true; }, 60); }
    }
    var auto = (host.getAttribute("data-autopane") || "").split(" ").filter(Boolean), qs = new URLSearchParams(location.search);
    auto.forEach(function (r) { var kv = r.split(":"); if (qs.has(kv[0])) showPane(kv[1]); });
    fromHash();
    window.addEventListener("hashchange", fromHash);
    document.addEventListener("click", function (e) {
      var a = e.target.closest && e.target.closest('a[href^="#"]'); if (!a) return;
      var id = a.getAttribute("href").slice(1), el = id && document.getElementById(id);
      if (el && el.closest && el.closest(".ws-pane") && el.closest(".ws-pane").hidden) { e.preventDefault(); history.replaceState(null, "", "#" + id); fromHash(); }
    });
  }

  /* ---------------- subscribe opens as a dialog ---------------- */
  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest('a[href="#subscribe"], [data-ax-sub]');
    var d = $("ax-sub"); if (!a || !d) return;
    e.preventDefault();
    if (d.showModal) d.showModal(); else d.setAttribute("open", "");
    var i = d.querySelector("input[type=email]"); if (i) i.focus();
  });

  document.addEventListener("click", function (e) { var a = e.target.closest && e.target.closest('a.linkish[href="#"]'); if (a) e.preventDefault(); });

  /* ---------------- boot ---------------- */
  renderPersp(); freshness();
  if (P[PAGE]) P[PAGE]();
})();
