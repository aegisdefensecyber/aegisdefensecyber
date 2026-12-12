/* Aegis ThreatWatch — relationship explorer (no dependencies, no innerHTML with data). */
(function () {
  "use strict";
  var SVGNS = "http://www.w3.org/2000/svg";
  // Six side-by-side columns, left to right, spanning the full page width.
  var ROWS = { technique: 0, actor: 1, campaign: 2, cve: 3, ioc: 4, industry: 5, geography: 5 };
  var ROW_LABEL = ["ATT&CK technique", "Threat actors", "Campaign", "CVE", "Indicator of compromise", "Industry / category"];
  var CONF = { low: 1, moderate: 2, high: 3 };
  var REL = { attributed: "conducts (attributed)", exploits: "exploits", observed_targeting: "targets",
              possible_exposure: "possible exposure", uses: "uses technique", indicator: "indicator",
              maps_to: "maps to technique" };
  var NH = 30, SY = 40, HEAD = 46, GAP = 10, PAD = 10;
  var COLOR = ["#9b87d9", "#d97b7b", "#d9a94e", "#5f97d9", "#4bb8a9", "#6fbf7f"];
  var EL = { nodes: {}, edges: [] }, hover = null;

  var G, byId = {}, selected = null;
  var $ = function (id) { return document.getElementById(id); };

  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === "text") n.textContent = attrs[k]; else if (k === "cls") n.className = attrs[k]; else n.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return n;
  }
  function sv(tag, attrs) { var n = document.createElementNS(SVGNS, tag); Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); }); return n; }
  function safeHref(u) { return typeof u === "string" && /^https:\/\/[^\s"'<>]+$/.test(u) ? u : null; }
  function link(u, t) { var h = safeHref(u); return h ? el("a", { href: h, rel: "noopener noreferrer", text: t }) : document.createTextNode(t); }
  // ---- indicator research links: point to pages ABOUT an indicator, never to the indicator itself
  function refang(v) { return String(v).replace(/\[\.\]/g, ".").replace(/^hxxp/i, "http").replace(/\[:\]/g, ":"); }
  function iocSource(id) {
    var e = (G.edges || []).filter(function (x) { return x.target === id || x.source === id; })[0];
    return e && e.evidence && safeHref(e.evidence.url) ? e.evidence.url : null;
  }
  function iocLinks(n) {
    var v = refang(n.label), t = n.iocType, out = [], enc = encodeURIComponent;
    var src = iocSource(n.id);
    if (src) out.push([src, n.source === "CISA advisory" ? "CISA advisory " + (n.ref || "") : "ThreatFox record"]);
    if (/^(sha256|sha1|md5)$/.test(t) && /^[0-9a-fA-F]{32,64}$/.test(v)) {
      out.push(["https://www.virustotal.com/gui/file/" + v.toLowerCase(), "VirusTotal"]);
      out.push(["https://otx.alienvault.com/indicator/file/" + v.toLowerCase(), "AlienVault OTX"]);
      out.push(["https://bazaar.abuse.ch/browse.php?search=" + enc((t === "md5" ? "md5:" : t === "sha1" ? "sha1:" : "sha256:") + v.toLowerCase()), "MalwareBazaar"]);
    } else if (t === "domain" && /^[A-Za-z0-9.-]{3,253}$/.test(v)) {
      out.push(["https://www.virustotal.com/gui/domain/" + v.toLowerCase(), "VirusTotal"]);
      out.push(["https://otx.alienvault.com/indicator/domain/" + v.toLowerCase(), "AlienVault OTX"]);
    } else if (/^ipv[46]$/.test(t)) {
      var ip = v.replace(/:\d+$/, "");
      if (/^[0-9a-fA-F.:]{3,45}$/.test(ip)) {
        out.push(["https://www.virustotal.com/gui/ip-address/" + ip, "VirusTotal"]);
        out.push(["https://otx.alienvault.com/indicator/ip/" + ip, "AlienVault OTX"]);
        out.push(["https://www.abuseipdb.com/check/" + ip, "AbuseIPDB"]);
      }
    } else if (t === "url") {
      out.push(["https://www.virustotal.com/gui/search/" + enc(enc(v)), "VirusTotal"]);
      out.push(["https://urlhaus.abuse.ch/browse.php?search=" + enc(v), "URLhaus"]);
    }
    return out.filter(function (x) { return safeHref(x[0]); });
  }
  function newTab(a) { a.target = "_blank"; return a; }

  function trunc(s, n) { return s.length > n ? s.slice(0, n - 1) + "…" : s; }

  // ------------------------------------------------------------ any-CVE search
  // Searching an exact CVE ID adds what public sources say about it: ATT&CK groups/campaigns that
  // exploited it (cve-index.json), CTID technique mappings from the site's catalog, or — for CVEs
  // outside the catalog — the official CVE List record, fetched live.
  var CVE_Q = /^CVE-\d{4}-\d{4,7}$/i, cveIdxP = null, looked = {}, lookupNote = {}, xid = 0;
  function getJSON(u) { return fetch(u, { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }); }
  function addNode(n) { if (!byId[n.id]) { byId[n.id] = n; G.nodes.push(n); } else { Object.keys(n).forEach(function (k) { if (byId[n.id][k] == null || byId[n.id][k] === "") byId[n.id][k] = n[k]; }); } return byId[n.id]; }
  function addEdge(e) {
    var dup = G.edges.some(function (x) { return x.source === e.source && x.target === e.target && x.relation === e.relation; });
    if (!dup) { e.id = "x" + (++xid); G.edges.push(e); }
  }
  function ensureCve(raw) {
    var id = raw.toUpperCase(), cid = "c-" + id;
    if (looked[id]) return looked[id];
    cveIdxP = cveIdxP || getJSON("data/cve-index.json").catch(function () { return { cves: {} }; });
    var localP = getJSON("data/cves/" + id.split("-")[1] + "/" + id + ".json").catch(function () { return null; });
    looked[id] = Promise.all([cveIdxP, localP]).then(function (res) {
      var idx = (res[0].cves || {})[id] || [], rec = res[1];
      var listP = rec ? Promise.resolve(null) : (window.TWCveList ? window.TWCveList.lookup(id).catch(function () { return "error"; }) : Promise.resolve("error"));
      return listP.then(function (lst) {
        var known = !!byId[cid];
        if (!rec && !lst && !known && !idx.length) { lookupNote[id] = "notfound"; return; }
        var cv = rec ? rec.cvss : lst && lst !== "error" ? lst.cvss : null;
        var kev = rec ? !!(rec.kev && rec.kev.dateAdded) : !!(lst && lst.kev);
        var exp = rec && rec.exploitation ? (rec.exploitation.inTheWild ? "confirmed" : rec.exploitation.zeroDay ? "zero-day" : null) : null;
        if (!exp && lst && lst.ssvc && lst.ssvc.Exploitation) exp = "CISA SSVC: " + lst.ssvc.Exploitation;
        addNode({ id: cid, type: "cve", label: id,
          product: rec ? ((rec.vendor || "") + " " + (rec.product || "")).trim() : lst && lst !== "error" ? ((lst.vendor || "") + " " + (lst.product || "")).trim() : null,
          kev: kev, exploitation: exp || (kev ? "confirmed" : null), epss: null, cvss: cv ? cv.score : null,
          description: rec ? rec.description : lst && lst !== "error" ? lst.description : null,
          recordFrom: rec ? "ThreatWatch catalog" : lst && lst !== "error" ? "official CVE List (fetched live)" : null,
          recordUrl: "https://www.cve.org/CVERecord?id=" + id });
        idx.forEach(function (r) {
          var wid = (r.kind === "actor" ? "a-" : "k-") + r.attackId;
          addNode(r.kind === "actor" ? { id: wid, type: "actor", label: r.name, aliases: r.aliases || [], profile: r.url, attackId: r.attackId }
                                     : { id: wid, type: "campaign", label: r.name, url: r.url, attackId: r.attackId });
          var ev = { type: "MITRE ATT&CK", url: r.url, provenance: "MITRE ATT&CK Enterprise" };
          addEdge({ source: wid, target: cid, relation: "exploits", confidence: r.confidence, evidence: ev,
                    why: (r.via ? "Via " + r.via + ", malware ATT&CK says " + r.name + " uses: " : "") + (r.why || "MITRE ATT&CK links " + r.name + " to " + id + ".") });
          if (r.technique && r.technique.id) {
            var tid = "t-" + r.technique.id;
            addNode({ id: tid, type: "technique", label: r.technique.id + " " + r.technique.name, url: r.technique.url });
            addEdge({ source: wid, target: tid, relation: "uses", confidence: r.confidence, evidence: ev,
                      why: r.name + " used " + r.technique.name + " with " + id + " (MITRE ATT&CK)." });
          }
        });
        ((rec && rec.attack && rec.attack.techniques) || []).forEach(function (t) {
          if (!t.id) return;
          var tid = "t-" + t.id;
          addNode({ id: tid, type: "technique", label: t.id + " " + t.name, url: t.url });
          addEdge({ source: tid, target: cid, relation: "maps_to", confidence: "moderate",
                    evidence: { type: (t.via || "").indexOf("CTID") >= 0 ? "CTID KEV mapping" : "ATT&CK mapping", url: t.url, provenance: t.via || "" },
                    why: "Mapped technique" + (t.mappingType ? " (" + t.mappingType.replace(/_/g, " ") + ")" : "") + (t.via ? " · " + t.via : "") + "." });
        });
        lookupNote[id] = lst === "error" ? "listerror" : "ok";
      });
    });
    return looked[id];
  }
  function lookupStatus(text, cls) {
    var p = $("cve-lookup");
    if (!p) { p = el("p", { id: "cve-lookup", cls: "notice info" }); $("filters").insertAdjacentElement("afterend", p); }
    p.className = "notice " + (cls || "info"); p.textContent = text || ""; p.hidden = !text;
  }
  function onQuery() {
    var q = $("f-q").value.trim();
    if (!CVE_Q.test(q)) { lookupStatus(""); render(); return; }
    var id = q.toUpperCase();
    lookupStatus("Looking up " + id + "…");
    render();
    ensureCve(id).then(function () {
      if ($("f-q").value.trim().toUpperCase() !== id) return;
      var note = lookupNote[id], n = byId["c-" + id];
      if (note === "notfound") { lookupStatus(id + " was not found in the official CVE List. Check the ID.", "warn"); render(); return; }
      var links = G.edges.filter(function (e) { return e.source === "c-" + id || e.target === "c-" + id; }).length;
      lookupStatus(links ? id + ": " + links + " publicly sourced link" + (links === 1 ? "" : "s") + " shown. Select any box to see the evidence."
        : id + " is a real CVE, but no public source we use (MITRE ATT&CK, CTID mappings, CISA, ThreatFox) links it to a threat actor, campaign, technique or indicator yet."
          + (note === "listerror" ? " The CVE List could not be reached for its details." : ""), links ? "info" : "warn");
      selected = n ? n.id : null;
      render();
    });
  }

  // ------------------------------------------------------------ filtering
  function filteredEdges() {
    var minC = CONF[$("f-conf").value] || 1, ev = $("f-ev").value, since = $("f-since").value,
        exp = $("f-exposure").checked;
    return G.edges.filter(function (e) {
      if ((CONF[e.confidence] || 0) < minC) return false;
      if (ev && (e.evidence || {}).type !== ev) return false;
      if (since && ((e.evidence || {}).lastObserved || "") < since) return false;
      if (!exp && e.relation === "possible_exposure") return false;
      return true;
    });
  }

  function neighbourhood(seeds, edges) {
    var adj = {};
    edges.forEach(function (e) { (adj[e.source] = adj[e.source] || []).push(e.target); (adj[e.target] = adj[e.target] || []).push(e.source); });
    var seen = {}, q = seeds.map(function (s) { return [s, true]; });
    while (q.length) {
      var cur = q.shift(), id = cur[0], isSeed = cur[1];
      if (seen[id]) continue;
      seen[id] = true;
      var t = byId[id].type;
      (adj[id] || []).forEach(function (o) {
        var ot = byId[o].type;
        if (isSeed || t === "campaign") q.push([o, false]);
        else if (t === "actor" && ot === "technique") q.push([o, false]);
        // non-seed leaves (CVE, industry, geography, technique) do not expand: avoids
        // leaking unrelated campaigns through a shared CVE or sector.
      });
    }
    return seen;
  }

  function compute() {
    var edges = filteredEdges();
    var sets = [];
    var q = $("f-q").value.trim().toLowerCase();
    if (q) {
      var seeds = G.nodes.filter(function (n) {
        return (n.label || "").toLowerCase().indexOf(q) >= 0 || (n.aliases || []).some(function (a) { return a.toLowerCase().indexOf(q) >= 0; });
      }).map(function (n) { return n.id; });
      sets.push(neighbourhood(seeds, edges));
    }
    ["f-ind", "f-geo"].forEach(function (f) { if ($(f).value) sets.push(neighbourhood([$(f).value], edges)); });
    if (sets.length) edges = edges.filter(function (e) { return sets.every(function (s) { return s[e.source] && s[e.target]; }); });
    var nodes = {};
    edges.forEach(function (e) { nodes[e.source] = nodes[e.target] = true; });
    var qq = $("f-q").value.trim().toUpperCase();
    if (CVE_Q.test(qq) && byId["c-" + qq]) nodes["c-" + qq] = true;   // a searched CVE shows even with no links
    return { edges: edges, nodes: nodes };
  }

  // ------------------------------------------------------------ rendering
  function render() {
    var view = compute(), svg = $("graph");
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    var rows = [[], [], [], [], [], []];
    G.nodes.forEach(function (n) { if (view.nodes[n.id] && ROWS[n.type] != null) rows[ROWS[n.type]].push(n); });
    // order each band to keep links short: campaigns alphabetically, then every other band by the
    // average position of the nodes it links to (barycentre), which reduces crossing lines.
    var adj = {};
    view.edges.forEach(function (e) { (adj[e.source] = adj[e.source] || []).push(e.target); (adj[e.target] = adj[e.target] || []).push(e.source); });
    var rank = {};
    function place(ri, byLabel) {
      var list = rows[ri];
      list.forEach(function (n) {
        var ks = (adj[n.id] || []).filter(function (o) { return rank[o] != null; }).map(function (o) { return rank[o]; });
        n._b = byLabel || !ks.length ? null : ks.reduce(function (a, b) { return a + b; }, 0) / ks.length;
      });
      list.sort(function (a, b) {
        if (a._b != null && b._b != null && a._b !== b._b) return a._b - b._b;
        if ((a._b == null) !== (b._b == null)) return a._b == null ? 1 : -1;
        return a.label.localeCompare(b.label);
      });
      list.forEach(function (n, i) { rank[n.id] = (i + 0.5) / list.length; });
    }
    place(2, true); place(1); place(3); place(0); place(4); place(5);
    var maxLen = Math.max.apply(null, rows.map(function (r) { return r.length; }).concat([1]));
    var wrap = svg.parentNode, W = Math.max(wrap.clientWidth - 20, 900);
    var SUBGAP = 6;
    // Long columns wrap into side-by-side sub-columns so the map stays short; short columns keep one.
    // only CVE and IOC columns wrap (short codes); names elsewhere need the full width
    var WRAPS = { 3: true, 4: true };
    var TR = Math.max(8, Math.max.apply(null, rows.map(function (l, i) { return WRAPS[i] ? Math.ceil(l.length / 2) : l.length; })));
    var subs = rows.map(function (l, i) { return WRAPS[i] && l.length > TR ? Math.min(3, Math.ceil(l.length / TR)) : 1; });
    TR = Math.max.apply(null, rows.map(function (l, i) { return Math.ceil(l.length / subs[i]); }).concat([1]));
    // Column widths fit their longest label and header; leftover width becomes space between columns.
    var font = getComputedStyle(svg).fontFamily || "sans-serif";
    var cv = render._cv || (render._cv = document.createElement("canvas").getContext("2d"));
    function tw(t, f) { cv.font = f + " " + font; return cv.measureText(t).width; }
    var colW = rows.map(function (list, i) {
      var small = subs[i] > 1, f = small ? "600 11px" : "600 12px";
      var box = list.reduce(function (m, n) { return Math.max(m, tw(n.label, f)); }, 0) + (small ? 20 : 28) + (i === 4 ? 26 : 0);
      box = Math.min(box, i === 0 ? 300 : 280);
      var inner = subs[i] * box + (subs[i] - 1) * SUBGAP;
      var head = tw(ROW_LABEL[i].toUpperCase(), "700 11.5px") + ROW_LABEL[i].length * 1.2 + 16;
      return Math.max(inner + 2 * PAD, head, 150);
    });
    var total = colW.reduce(function (a, b) { return a + b; }, 0), CG = GAP;
    // never squeeze columns below their labels: on narrow screens the map scrolls sideways instead
    var minGap = 28;
    // columns sit close together (at most 40px apart); the group is centred in the available width
    var maxGap = 40, lead = 0;
    if (total + minGap * (rows.length - 1) > W) { W = total + minGap * (rows.length - 1); CG = minGap; }
    else { CG = Math.min(maxGap, (W - total) / (rows.length - 1)); lead = (W - total - CG * (rows.length - 1)) / 2; }
    var colX = [], acc = lead;
    colW.forEach(function (w) { colX.push(acc); acc += w + CG; });
    // Labels never get cut off: a label too long for its box wraps onto more lines and the box grows.
    var TOPY = HEAD + 4, VG = 10, LH = 14, pos = {};
    function lines(txt, f, room) {
      var out = [], cur = "";
      txt.split(/(\s+|(?<=[\/.\-_\]]))/).filter(function (x) { return x && !/^\s+$/.test(x); }).forEach(function (wd) {
        var tryS = cur ? cur + (/[\/.\-_\]]$/.test(cur) ? "" : " ") + wd : wd;
        if (!cur || tw(tryS, f) <= room) { cur = tryS; }
        else { out.push(cur); cur = wd; }
        while (tw(cur, f) > room && cur.length > 1) {      // a single token longer than the box: hard-break it
          var k = cur.length; while (k > 1 && tw(cur.slice(0, k), f) > room) k--;
          out.push(cur.slice(0, k)); cur = cur.slice(k);
        }
      });
      if (cur) out.push(cur);
      return out.length ? out : [txt];
    }
    rows.forEach(function (list, ci) {
      var s = subs[ci], w = (colW[ci] - 2 * PAD - (s - 1) * SUBGAP) / s, x0 = colX[ci] + PAD;
      var sm = s > 1, f = sm ? "600 11px" : "600 12px";
      list.forEach(function (n, i) {
        var ls = lines(n.label, f, w - (sm ? 14 : 20) - (n.type === "ioc" ? 26 : 0));
        pos[n.id] = { x: x0 + (s > 1 ? (i % s) * (w + SUBGAP) : 0), y: 0, w: w, h: Math.max(NH, ls.length * LH + 14), lines: ls, sm: sm };
      });
      if (s > 1) {                                           // grid: each row as tall as its tallest box
        var y = TOPY;
        for (var r = 0; r * s < list.length; r++) {
          var row = list.slice(r * s, r * s + s), rh = Math.max.apply(null, row.map(function (n) { return pos[n.id].h; }));
          row.forEach(function (n) { pos[n.id].y = y; });
          y += rh + VG;
        }
      } else {
        var y2 = TOPY; list.forEach(function (n) { pos[n.id].y = y2; y2 += pos[n.id].h + VG; });
      }
    });
    function bottomOf(list) { return list.reduce(function (m, n) { return Math.max(m, pos[n.id].y + pos[n.id].h); }, TOPY); }
    var BOTTOM = Math.max.apply(null, rows.map(bottomOf));
    // Single columns: each box moves level with the boxes it links to, keeping boxes apart.
    for (var pass = 0; pass < 4; pass++) {
      rows.forEach(function (list, ci) {
        if (subs[ci] > 1 || !list.length) return;
        list.forEach(function (n) {
          var cs = (adj[n.id] || []).filter(function (o) { return pos[o]; }).map(function (o) { return pos[o].y + pos[o].h / 2; });
          n._d = (cs.length ? cs.reduce(function (a, b) { return a + b; }, 0) / cs.length : pos[n.id].y + pos[n.id].h / 2) - pos[n.id].h / 2;
        });
        list.sort(function (a, b) { return a._d - b._d; });
        var prevB = -1e9;
        list.forEach(function (n) { var q = pos[n.id]; q.y = Math.max(n._d, prevB + VG, TOPY); prevB = q.y + q.h; });
        var nextT = 1e9;
        for (var i = list.length - 1; i >= 0; i--) { var q = pos[list[i].id]; q.y = Math.min(q.y, nextT - VG - q.h, BOTTOM - q.h); nextT = q.y; }
      });
    }
    var H = BOTTOM + 14;
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("width", W);
    svg.setAttribute("height", H);
    ROW_LABEL.forEach(function (l, i) {
      var x = colX[i], CW = colW[i];
      svg.appendChild(sv("rect", { x: x, y: 0, width: CW, height: H, rx: 4, "class": "col-bg" }));
      var t = sv("text", { x: x + CW / 2, y: 20, "text-anchor": "middle", "class": "col-h" });
      t.textContent = l.toUpperCase(); svg.appendChild(t);
      svg.appendChild(sv("rect", { x: x + CW / 2 - 28, y: 30, width: 56, height: 2, rx: 1, fill: COLOR[i] }));
    });

    if (!Object.keys(view.nodes).length) {
      var t = sv("text", { x: 8, y: HEAD + 30, fill: "#B1C3D3", "font-size": "14" });
      t.textContent = "No verified relationships match these filters.";
      svg.appendChild(t);
    }
    EL = { nodes: {}, edges: [] };
    var eg = sv("g", {});
    view.edges.forEach(function (e) {
      var a = pos[e.source], b = pos[e.target];
      if (!a || !b) return;
      var l = a.x <= b.x ? a : b, r = a.x <= b.x ? b : a;
      var x1 = l.x + l.w, y1 = l.y + l.h / 2, x2 = r.x, y2 = r.y + r.h / 2, mx = (x1 + x2) / 2;
      var long = Math.abs(ROWS[byId[e.source].type] - ROWS[byId[e.target].type]) > 1;
      var cls = "edge" + (e.relation === "possible_exposure" ? " exposure" : "") + (long ? " long" : "");
      var p = sv("path", { d: "M" + x1 + "," + y1 + " C" + mx + "," + y1 + " " + mx + "," + y2 + " " + x2 + "," + y2,
                           "class": cls, "stroke-width": e.confidence === "high" ? 2 : 1 });
      var tt = sv("title", {}); tt.textContent = byId[e.source].label + " — " + REL[e.relation] + " — " + byId[e.target].label + " (" + e.confidence + " confidence)";
      p.appendChild(tt);
      EL.edges.push({ e: e, el: p });
      eg.appendChild(p);
    });
    svg.appendChild(eg);
    rows.forEach(function (list) {
      list.forEach(function (n) {
        var p = pos[n.id];
        var cls = "node" + (selected === n.id ? " sel" : "");
        var g = sv("g", { "class": cls, transform: "translate(" + p.x + "," + p.y + ")", tabindex: "0", role: "button",
                          "aria-pressed": selected === n.id ? "true" : "false",
                          "aria-label": n.type + ": " + n.label + ". Press Enter for details." });
        g.appendChild(sv("rect", { width: p.w, height: p.h, rx: 4 }));
        g.appendChild(sv("rect", { width: 3, height: p.h, rx: 1.5, fill: COLOR[ROWS[n.type]], "class": "stripe" }));
        var lab = sv("text", p.sm ? { x: 10, y: 0, "class": "sm" } : { x: 12, y: 0 });
        var y0 = (p.h - p.lines.length * LH) / 2 + LH - 3;
        p.lines.forEach(function (ln, li) {
          var ts = sv("tspan", { x: p.sm ? 10 : 12, y: y0 + li * LH }); ts.textContent = ln; lab.appendChild(ts);
        });
        g.appendChild(lab);
        var tt = sv("title", {}); tt.textContent = n.label; g.appendChild(tt);
        if (n.type === "ioc") {
          var first = iocLinks(n)[0];
          if (first) {
            var a = sv("a", { href: first[0], target: "_blank", rel: "noopener noreferrer", "class": "ioc-go",
                              "aria-label": "Read about this indicator on " + first[1] });
            a.setAttributeNS("http://www.w3.org/1999/xlink", "xlink:href", first[0]);
            a.appendChild(sv("rect", { x: p.w - 26, y: 0, width: 26, height: p.h, rx: 4 }));
            var ic = sv("text", { x: p.w - 13, y: p.h / 2 + 4, "text-anchor": "middle" }); ic.textContent = "↗"; a.appendChild(ic);
            var at = sv("title", {}); at.textContent = "Read about this indicator (" + first[1] + ")"; a.appendChild(at);
            a.addEventListener("click", function (ev) { ev.stopPropagation(); });
            g.appendChild(a);
          }
        }
        g.addEventListener("click", function () { select(n.id); });
        g.addEventListener("mouseenter", function () { hover = n.id; highlight(); });
        g.addEventListener("mouseleave", function () { hover = null; highlight(); });
        g.addEventListener("focus", function () { hover = n.id; highlight(); });
        g.addEventListener("blur", function () { hover = null; highlight(); });
        EL.nodes[n.id] = g;
        g.addEventListener("keydown", function (ev) { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); select(n.id, true); } });
        svg.appendChild(g);
      });
    });
    EL.view = view.edges;
    highlight();
    renderTable(view.edges);
    if (selected && !view.nodes[selected]) { selected = null; clearDetails(); }
    else if (selected) renderDetails(selected, view.edges);
  }

  // the whole chain through a node: walk left through lower columns and right through higher ones
  function chain(id, edges) {
    var out = { nodes: {}, edges: {} }, adj = {};
    edges.forEach(function (e) { (adj[e.source] = adj[e.source] || []).push(e); (adj[e.target] = adj[e.target] || []).push(e); });
    function walk(nid, dir) {
      out.nodes[nid] = true;
      (adj[nid] || []).forEach(function (e) {
        var o = e.source === nid ? e.target : e.source, d = ROWS[byId[o].type] - ROWS[byId[nid].type];
        if (d === 0 || (dir && Math.sign(d) !== dir)) return;
        out.edges[e.id] = true;
        if (!out.nodes[o]) walk(o, dir || Math.sign(d));
      });
    }
    walk(id, 0);
    return out;
  }
  function highlight() {
    var focusId = hover || selected, c = focusId && EL.view ? chain(focusId, EL.view) : null;
    $("graph").classList.toggle("focus", !!c);
    EL.edges.forEach(function (x) { x.el.classList.toggle("hi", !!(c && c.edges[x.e.id])); });
    Object.keys(EL.nodes).forEach(function (k) { EL.nodes[k].classList.toggle("hi", !!(c && c.nodes[k])); });
  }

  function connectedTo(id, edges) {
    var out = { nodes: {}, edges: {} }; out.nodes[id] = true;
    edges.forEach(function (e) { if (e.source === id || e.target === id) { out.edges[e.id] = true; out.nodes[e.source] = out.nodes[e.target] = true; } });
    return out;
  }

  function select(id, keepFocus) {
    selected = selected === id ? null : id;
    render();
    if (!selected) clearDetails();
    else { var md = $("map-detail") || $("details"); if (md.scrollIntoView) md.scrollIntoView({ behavior: "smooth", block: "start" }); }
    if (keepFocus) {
      var nodes = $("graph").querySelectorAll(".node");
      for (var i = 0; i < nodes.length; i++) if (nodes[i].getAttribute("aria-label").indexOf(byId[id].label + ".") >= 0) { nodes[i].focus(); break; }
    }
  }

  // "What we know" only appears, below the graph, once a node is selected
  function showDetails(on) { var md = $("map-detail"); if (md) md.hidden = !on; }
  function clearDetails() {
    showDetails(false);
    var d = $("details"); d.textContent = "";
    d.appendChild(el("h2", { id: "details-title", text: "Details" }));
    d.appendChild(el("p", { cls: "muted", text: "Select a node to see connected records, evidence, observation dates and why each relationship exists." }));
  }

  function renderDetails(id, edges) {
    showDetails(true);
    var n = byId[id], d = $("details"); d.textContent = "";
    d.appendChild(el("h2", { id: "details-title", text: n.label }));
    d.appendChild(el("p", { cls: "muted", text: n.type === "ioc" ? "Indicator of compromise" : n.type.charAt(0).toUpperCase() + n.type.slice(1) }));
    var facts = [];
    if (n.type === "actor") {
      facts.push("Aliases: " + ((n.aliases || []).join(", ") || "None recorded"));
      facts.push("Classification: " + (n.classification || "Unknown"));
      facts.push("Motivation: " + (n.motivation || "Unknown"));
      facts.push("Suspected origin: " + (n.origin || "Not assessed"));
    } else if (n.type === "cve") {
      facts.push("Product: " + (n.product || "Unknown"));
      facts.push("Exploitation: " + (n.exploitation || "Unknown") + (n.kev ? " · in CISA KEV" : " · not in KEV"));
      facts.push("EPSS: " + (n.epss != null ? n.epss : "Unknown") + " · CVSS: " + (n.cvss != null ? n.cvss : "Unknown"));
      if (n.recordFrom) facts.push("Record: " + n.recordFrom);
    } else if (n.type === "campaign") {
      facts.push("Timeframe: " + (n.timeframe || "Unknown"));
    } else if (n.type === "ioc") {
      facts.push("Type: " + ({ ipv4: "IPv4 address", ipv6: "IPv6 address", domain: "Domain", url: "URL", sha256: "SHA-256 file hash", md5: "MD5 file hash" }[n.iocType] || n.iocType));
      facts.push("Value (defanged, do not visit): " + n.label);
      facts.push("Source: " + n.source + (n.ref ? " · " + n.ref : ""));
      facts.push("First seen: " + (n.firstSeen || "Unknown") + (n.malware ? " · malware: " + n.malware : ""));
      var rl = iocLinks(n);
    } else if (n.type === "industry") {
      facts.push("Category taken from MITRE ATT&CK's descriptions of the linked campaigns and actors.");
    } else if (n.type === "geography") {
      facts.push("Scope: " + (n.scope || "victim geography") + " — not actor origin.");
    }
    if (facts.length) d.appendChild(el("ul", null, facts.map(function (f) { return el("li", { text: f }); })));
    if (n.type === "ioc" && rl && rl.length) {
      d.appendChild(el("h3", { text: "Research this indicator" }));
      d.appendChild(el("p", { cls: "ioc-links" }, rl.map(function (x) { return newTab(link(x[0], x[1] + " ↗")); })));
      d.appendChild(el("p", { cls: "muted", text: "These open reports about the indicator on research sites; they never open the indicator itself." }));
    }
    if (n.profile) d.appendChild(el("p", null, [link(n.profile, "Profile reference")]));
    if (n.url) d.appendChild(el("p", null, [link(n.url, "MITRE ATT&CK entry")]));
    if (n.type === "cve") {
      if (n.description) d.appendChild(el("p", { text: n.description.length > 600 ? n.description.slice(0, 599) + "…" : n.description }));
      var invB = window.TWInv ? window.TWInv.button(n.label, { from: "map", ref: n.label }) : null;
      if (invB && window.TWHunt) invB.addEventListener("click", function (ev) { ev.preventDefault(); window.TWHunt.open(n.label, { from: "map" }); });
      d.appendChild(el("p", { cls: "ioc-links" }, [
        invB,
        el("a", { href: "validate.html?cve=" + encodeURIComponent(n.label), text: "Open in Vulnerability Validation" }),
        newTab(link("https://www.cve.org/CVERecord?id=" + n.label, "CVE.org record ↗")),
        newTab(link("https://nvd.nist.gov/vuln/detail/" + n.label, "NVD ↗"))]));
    }

    var mine = edges.filter(function (e) { return e.source === id || e.target === id; });
    d.appendChild(el("h3", { text: "Connected records (" + mine.length + ")" }));
    d.appendChild(el("ul", null, mine.map(function (e) {
      var other = byId[e.source === id ? e.target : e.source], ev = e.evidence || {};
      return el("li", null, [
        el("strong", { text: (e.source === id ? REL[e.relation] + " → " : "← " + REL[e.relation] + " ") + other.label }),
        el("br"), e.why || "", el("br"),
        el("span", { cls: "muted", text: e.confidence + " confidence · " + (ev.type || "evidence type unknown") +
          " · report " + (ev.reportDate || "?") + " · observed " + (ev.firstObserved || "?") + " – " + (ev.lastObserved || "?") }),
        el("br"), link(ev.url, "Source"), ev.provenance ? el("span", { cls: "muted", text: " · " + ev.provenance }) : null
      ]);
    })));

    if (n.type === "actor") {
      var derived = [];
      edges.forEach(function (e) {
        if (e.source !== id || byId[e.target].type !== "campaign") return;
        edges.forEach(function (f) {
          if (f.source === e.target && (byId[f.target].type === "industry" || byId[f.target].type === "cve")) {
            derived.push(byId[f.target].label + " — via " + byId[e.target].label + " (" + REL[f.relation] + ", " +
              (CONF[f.confidence] < CONF[e.confidence] ? f.confidence : e.confidence) + " confidence)");
          }
        });
      });
      if (derived.length) {
        d.appendChild(el("h3", { text: "Derived links (through campaign evidence)" }));
        d.appendChild(el("ul", null, derived.map(function (t) { return el("li", { text: t }); })));
      }
    }
    d.appendChild(el("button", { type: "button", cls: "btn secondary", id: "clear-sel", text: "Clear selection" }));
    $("clear-sel").addEventListener("click", function () { selected = null; render(); clearDetails(); });
  }

  function cellFor(n) {
    var l = n.type === "ioc" ? iocLinks(n)[0] : null;
    return l ? el("td", null, [newTab(link(l[0], n.label + " ↗"))]) : el("td", { text: n.label });
  }
  function renderTable(edges) {
    var tb = $("rel-table").querySelector("tbody"); tb.textContent = "";
    $("list-count").textContent = edges.length + " relationship" + (edges.length === 1 ? "" : "s") + " shown.";
    if (!edges.length) { tb.appendChild(el("tr", null, [el("td", { colspan: "6", text: "No verified relationships match these filters." })])); return; }
    edges.forEach(function (e) {
      var ev = e.evidence || {};
      tb.appendChild(el("tr", null, [
        cellFor(byId[e.source]), el("td", { text: REL[e.relation] }), cellFor(byId[e.target]),
        el("td", { text: e.confidence }), el("td", { text: (ev.firstObserved || "?") + " – " + (ev.lastObserved || "?") }),
        el("td", null, [link(ev.url, ev.type || "source")])
      ]));
    });
  }

  // ------------------------------------------------------------ boot
  function fill(selId, items) {
    items.forEach(function (it) { $(selId).appendChild(el("option", { value: it[0], text: it[1] })); });
    // Hide filters the current dataset has no values for (e.g. industry/geography in the ATT&CK-derived map).
    var lab = $(selId).closest("label");
    if (lab) lab.hidden = !items.length;
  }

  // ------------------------------------------------------------ API for investigation mode (tw-hunt.js)
  var readyRes, ready = new Promise(function (res) { readyRes = res; });
  window.TWMap = {
    ready: ready,
    // Put a CVE in the explorer's search (the existing any-CVE lookup) and select its node when it exists.
    focusCve: function (id) {
      $("f-q").value = id;
      onQuery();
      return ensureCve(id).then(function () { if (byId["c-" + id]) { selected = "c-" + id; render(); } return byId["c-" + id] || null; });
    },
    focusText: function (q) { $("f-q").value = q || ""; selected = null; onQuery(); },
    clear: function () { $("filters").reset(); selected = null; lookupStatus(""); clearDetails(); render(); },
    node: function (id) { return byId[id] || null; },
    edgesOf: function (id) { return (G ? G.edges : []).filter(function (e) { return e.source === id || e.target === id; }); },
    graph: function () { return G; }
  };

  fetch("data/relationships.json", { cache: "no-cache" }).then(function (r) { return r.json(); }).then(function (g) {
    G = g;
    G.nodes.forEach(function (n) { byId[n.id] = n; });
    G.edges = G.edges.filter(function (e) { return byId[e.source] && byId[e.target]; });
    var banner = $("dataset-banner");
    if (!G.dataset || G.dataset.status !== "verified") {
      banner.appendChild(el("p", { cls: "notice demo" }, [el("strong", { text: "Demonstration data. " }),
        (G.dataset && G.dataset.label) || "These relationships are illustrative and are not live, verified threat attribution."]));
    } else {
      banner.appendChild(el("p", { cls: "notice info", text: "Verified, source-linked dataset · updated " + G.dataset.updatedAt }));
    }
    fill("f-ind", G.nodes.filter(function (n) { return n.type === "industry"; }).map(function (n) { return [n.id, n.label]; }));
    fill("f-geo", G.nodes.filter(function (n) { return n.type === "geography"; }).map(function (n) { return [n.id, n.label]; }));
    var types = {}; G.edges.forEach(function (e) { if (e.evidence && e.evidence.type) types[e.evidence.type] = true; });
    fill("f-ev", Object.keys(types).sort().map(function (t) { return [t, t]; }));
    ["f-q", "f-ind", "f-geo", "f-conf", "f-ev", "f-since", "f-exposure"].forEach(function (id) {
      $(id).addEventListener(id === "f-q" ? "input" : "change", id === "f-q" ? onQuery : render);
    });
    $("filters").addEventListener("submit", function (e) { e.preventDefault(); });
    var q0 = new URLSearchParams(location.search).get("q");
    if (q0) { $("f-q").value = q0.slice(0, 80); setTimeout(onQuery, 0); }
    readyRes(true);
    $("f-reset").addEventListener("click", function () { $("filters").reset(); selected = null; clearDetails(); render(); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && selected) { selected = null; clearDetails(); render(); } });
    render();
    var rt; window.addEventListener("resize", function () { clearTimeout(rt); rt = setTimeout(render, 150); });
  }).catch(function () {
    readyRes(false);
    $("dataset-banner").appendChild(el("p", { cls: "notice", text: "Relationship data could not be loaded." }));
  });
})();
