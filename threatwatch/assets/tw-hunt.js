/* Aegis ThreatWatch: unified threat hunting & investigation workspace on the Threat Map (no dependencies,
 * no innerHTML with data).
 *
 * Investigation mode is entered by a deep link (map.html?investigate=CVE-…&from=…&ref=…&stage=N, built by
 * tw-investigate.js), by the Investigate button on a CVE node, or from the hunt search
 * (map.html?hunt=<type>:<key>). The default relationship explorer is unchanged when neither is present.
 *
 * Rules of evidence: everything shown comes from a published record and names its source. Missing
 * intelligence is shown as missing ("no verified events", "no attribution", "no rules"), never filled in.
 * Detection rules are labelled with their upstream status and "not validated by AEGIS". Analyst findings
 * stay in this browser (localStorage) and are never put in a URL or sent anywhere.
 */
(function () {
  "use strict";
  var INV = window.TWInv;
  if (!INV || !document.getElementById("inv")) return;
  var $ = function (id) { return document.getElementById(id); };
  var TECH_RE = /^T\d{4}(\.\d{3})?$/;
  var STAGES = [
    { key: "events", label: "Events", title: "Select cybersecurity events", output: "Relevant documented events, or a statement that none are verified" },
    { key: "actors", label: "Actor / campaign", title: "Identify actor and campaign", output: "Threat profile" },
    { key: "vulns", label: "Vulnerabilities", title: "Identify associated vulnerabilities", output: "Exposure assessment" },
    { key: "techniques", label: "Techniques", title: "Review attack techniques", output: "Hunting hypotheses" },
    { key: "logs", label: "Logs / rules", title: "Identify logs and detection rules", output: "Evidence collection plan" },
    { key: "hunt", label: "Hunt", title: "Conduct threat hunt", output: "Defensive hunt package" },
    { key: "validate", label: "Validate", title: "Validate findings", output: "Evidence-based conclusion" },
    { key: "remediate", label: "Remediate", title: "Contain and remediate", output: "Response plan" },
    { key: "monitor", label: "Monitor", title: "Continuously monitor", output: "Monitoring plan and reassessment triggers" }
  ];
  var FINDINGS = [["none", "No evidence identified"], ["telemetry", "Insufficient telemetry"], ["suspicious", "Suspicious activity"],
                  ["probable", "Probable compromise"], ["confirmed", "Confirmed compromise"], ["fp", "False positive"]];
  // hunt entity types: validation of the key, default stage, label
  var ENTITY = {
    technique: { re: TECH_RE, stage: 4, label: "ATT&CK technique" },
    tactic: { re: /^[a-z-]{3,40}$/, stage: 4, label: "Attack tactic" },
    actor: { re: /^G\d{4}$/, stage: 2, label: "Threat actor" },
    software: { re: /^S\d{4}$/, stage: 2, label: "Malware / tool" },
    process: { re: /^[a-z0-9_.-]{1,60}$/, stage: 6, label: "Executable / process" },
    cmd: { re: /^[^\u0000-\u001f<>]{3,48}$/, stage: 6, label: "Command-line pattern" },
    event: { re: /^[A-Za-z0-9][A-Za-z0-9:_ .\/-]{1,80}$/, stage: 5, label: "Log event" },
    logsource: { re: /^[A-Za-z0-9][A-Za-z0-9:_ .\/()-]{1,80}$/, stage: 5, label: "Log source" },
    os: { re: /^[A-Za-z0-9 ()]{2,40}$/, stage: 4, label: "Operating system / platform" }
  };
  var S = null;              // current investigation state
  var cache = {};

  // ------------------------------------------------------------------ helpers
  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v == null || v === false) return;
      if (k === "text") n.textContent = v; else if (k === "cls") n.className = v; else n.setAttribute(k, v === true ? "" : v);
    });
    (kids || []).forEach(function (c) { if (c != null && c !== false) n.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c); });
    return n;
  }
  function safeHref(u) { return typeof u === "string" && /^https:\/\/[^\s"'<>]+$/.test(u) ? u : null; }
  function ext(u, t) { var h = safeHref(u); return h ? el("a", { href: h, rel: "noopener noreferrer", target: "_blank", text: t + " ↗" }) : document.createTextNode(t); }
  function J(u) {
    if (!cache[u]) {
      cache[u] = fetch(u, { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(u + " " + r.status); return r.json(); });
      cache[u].catch(function () { delete cache[u]; });
    }
    return cache[u];
  }
  function soft(p, d) { return p.catch(function () { return d; }); }
  function uniq(a) { var s = {}; return a.filter(function (x) { if (x == null || s[x]) return false; s[x] = 1; return true; }); }
  function trunc(s, n) { s = String(s || ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; }
  function note(text, cls) { return el("p", { cls: "notice " + (cls || "info"), text: text }); }
  function muted(text) { return el("p", { cls: "muted", text: text }); }
  function h3(t) { return el("h3", { text: t }); }
  function li(kids) { return el("li", null, Array.isArray(kids) ? kids : [kids]); }
  function ul(items, cls) { return el("ul", { cls: cls || "inv-list" }, items); }
  function chip(t, cls) { return el("span", { cls: "inv-chip " + (cls || ""), text: t }); }
  function store(k, v) { try { if (v === undefined) return JSON.parse(localStorage.getItem(k) || "null"); if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, JSON.stringify(v)); } catch (e) { return null; } }
  function pct(v) { return (v * 100).toFixed(1) + "%"; }

  // ------------------------------------------------------------------ data
  var D = {
    index: function () { return J("data/hunt/index.json"); },
    shard: function (t) { return TECH_RE.test(t) ? soft(J("data/hunt/t/" + t + ".json"), null) : Promise.resolve(null); },
    entities: function () { return J("data/hunt/entities.json"); },
    events: function () { return soft(J("data/hunt/events.json"), { events: [] }); },
    cveRules: function () { return soft(J("data/hunt/cve-rules.json"), { cves: {} }); },
    cveIndex: function () { return soft(J("data/cve-index.json"), { cves: {} }); },
    record: function (c) { return soft(J("data/cves/" + c.split("-")[1] + "/" + c + ".json"), null); },
    gi: function () {
      return Promise.all([soft(J("../global-intelligence/data/active-threats.json"), { records: [] }),
                          soft(J("../global-intelligence/data/historical-threats.json"), { records: [] })])
        .then(function (r) { return (r[0].records || []).concat(r[1].records || []).filter(function (x) { return !x.demo; }); });
    },
    alerts: function () { return soft(J("data/watch/alerts.json"), { events: [] }); },
    incidents: function () { return soft(J("data/incidents/cve-history.json"), { cves: {} }); },
    weakness: function () { return soft(J("data/incidents/cwe-history.json"), { cwes: {} }); },
    epss: function () { return soft(J("data/cves/epss.json"), { scores: {} }); },
    playbooks: function () { return soft(J("data/validation/playbooks.json"), { playbooks: [] }); }
  };

  // Build the investigation context for a CVE: catalog record (or live CVE List record), ATT&CK actors,
  // and the techniques to hunt. Every item keeps the source it came from.
  function loadCve(cve) {
    return Promise.all([D.record(cve), D.cveIndex(), soft(D.index(), null)]).then(function (r) {
      var rec = r[0], idx = (r[1].cves || {})[cve] || [], ctx = { cve: cve, rec: rec, live: null, hunt: r[2], actors: [], techniques: [], suggested: [] };
      var liveP = rec ? Promise.resolve(null) : (window.TWCveList ? window.TWCveList.lookup(cve).catch(function () { return "error"; }) : Promise.resolve("error"));
      return liveP.then(function (live) {
        ctx.live = live && live !== "error" ? live : null;
        ctx.liveError = live === "error";
        var actors = {};
        idx.forEach(function (x) {
          var k = x.attackId;
          actors[k] = actors[k] || { id: k, kind: x.kind, name: x.name, aliases: x.aliases || [], url: x.url, evidence: [] };
          actors[k].evidence.push({ why: x.why, confidence: x.confidence, via: x.via, url: x.url, source: "MITRE ATT&CK" });
          if (x.technique && x.technique.id && TECH_RE.test(x.technique.id)) ctx.techniques.push({ id: x.technique.id, via: "ATT&CK: " + x.name });
        });
        var intel = (rec && rec.intel) || {};
        (intel.groups || []).concat((intel.campaigns || []).map(function (c) { return Object.assign({ kind: "campaign" }, c); })).forEach(function (g) {
          if (!g.id) return;
          actors[g.id] = actors[g.id] || { id: g.id, kind: g.kind || "actor", name: g.name, aliases: [], url: g.url, evidence: [] };
          if (!actors[g.id].evidence.length) actors[g.id].evidence.push({ why: "MITRE ATT&CK links " + g.name + " to " + cve + ".", confidence: "moderate", url: g.url, source: "MITRE ATT&CK (catalog intel)" });
        });
        ctx.actors = Object.keys(actors).map(function (k) { return actors[k]; });
        ((rec && rec.attack && rec.attack.techniques) || []).forEach(function (t) {
          if (TECH_RE.test(t.id)) ctx.techniques.push({ id: t.id, via: t.via || "ATT&CK mapping", mappingType: t.mappingType });
        });
        var seen = {};
        ctx.techniques = ctx.techniques.filter(function (t) { if (seen[t.id]) return false; seen[t.id] = 1; return true; });
        if (!ctx.techniques.length) ctx.suggested = suggestFromVector(ctx);
        return ctx;
      });
    });
  }
  // When no ATT&CK mapping exists, offer the exploitation technique the CVSS vector implies, clearly labelled.
  function suggestFromVector(ctx) {
    var cv = (ctx.rec && ctx.rec.cvss) || (ctx.live && ctx.live.cvss) || {};
    var v = String(cv.vector || ""), av = cv.attackVector || (/AV:N/.test(v) ? "NETWORK" : /AV:L/.test(v) ? "LOCAL" : /AV:A/.test(v) ? "ADJACENT_NETWORK" : "");
    var ui = cv.userInteraction || (/UI:R|UI:P|UI:A/.test(v) ? "REQUIRED" : /UI:N/.test(v) ? "NONE" : "");
    var out = [];
    if (av === "NETWORK" && ui !== "REQUIRED") out.push({ id: "T1190", via: "Suggested by AEGIS from the CVSS vector (network, no user interaction): not an ATT&CK mapping" });
    if (ui === "REQUIRED") out.push({ id: "T1203", via: "Suggested by AEGIS from the CVSS vector (user interaction required): not an ATT&CK mapping" });
    if (av === "LOCAL") out.push({ id: "T1068", via: "Suggested by AEGIS from the CVSS vector (local access): not an ATT&CK mapping" });
    return out;
  }

  // Context for a searched entity (technique, actor, process, event…): the techniques to hunt.
  function loadEntity(type, key) {
    return Promise.all([D.index(), D.entities(), D.events()]).then(function (r) {
      var idx = r[0], ent = r[1], evs = r[2].events || [], ctx = { entity: { type: type, key: key, label: key }, hunt: idx, techniques: [], actors: [] };
      var T = idx.techniques || {};
      function byRules(list) { return uniq(list).filter(function (t) { return T[t]; }).sort(function (a, b) { return (T[b][3] || 0) - (T[a][3] || 0); }); }
      if (type === "technique") {
        if (!T[key]) return null;
        ctx.entity.label = key + " " + T[key][0];
        ctx.techniques = [{ id: key, via: "Searched technique" }];
      } else if (type === "tactic") {
        var tac = (idx.tactics || []).filter(function (t) { return t.short === key; })[0];
        if (!tac) return null;
        ctx.entity.label = tac.name + " (" + tac.id + ")";
        ctx.techniques = byRules(Object.keys(T).filter(function (t) { return T[t][1].indexOf(tac.name) >= 0 && !T[t][5]; })).slice(0, 12).map(function (t) { return { id: t, via: tac.name + " technique (most detection rules first)" }; });
      } else if (type === "actor" || type === "software") {
        var row = (type === "actor" ? ent.groups : ent.software).filter(function (g) { return g[0] === key; })[0];
        if (!row) return null;
        ctx.entity.label = row[1] + " (" + row[0] + ")";
        var techs = type === "actor" ? row[4] : row[5];
        ctx.actors = [{ id: row[0], kind: type === "actor" ? "actor" : row[2], name: row[1], aliases: type === "actor" ? row[2] : row[3], url: type === "actor" ? row[3] : row[4],
                        software: type === "actor" ? row[5] : [], allTechniques: techs,
                        evidence: [{ why: "MITRE ATT&CK profile: " + techs.length + " techniques recorded.", confidence: "high", url: type === "actor" ? row[3] : row[4], source: "MITRE ATT&CK" }] }];
        ctx.techniques = byRules(techs).slice(0, 12).map(function (t) { return { id: t, via: "Used by " + row[1] + " (MITRE ATT&CK)" }; });
      } else if (type === "process") {
        var p = (ent.processes || {})[key];
        if (!p) return null;
        ctx.entity.label = key;
        ctx.ruleFilter = function (rule) { return (rule.processes || []).indexOf(key) >= 0; };
        ctx.lolbas = p.lolbas || null;
        ctx.techniques = byRules(p.t).slice(0, 12).map(function (t) { return { id: t, via: "Rules that reference " + key }; });
      } else if (type === "cmd") {
        var hits = Object.keys(ent.cmd || {}).filter(function (c) { return c.indexOf(key.toLowerCase()) >= 0; });
        if (!hits.length) return null;
        ctx.entity.label = "“" + key + "”";
        ctx.ruleFilter = function (rule) { return (rule.cmd || []).some(function (c) { return c.indexOf(key.toLowerCase()) >= 0; }); };
        ctx.techniques = byRules([].concat.apply([], hits.map(function (c) { return ent.cmd[c]; }))).slice(0, 12).map(function (t) { return { id: t, via: "Rules matching the command-line pattern" }; });
      } else if (type === "event" || type === "logsource") {
        var keys = Object.keys(ent.logsources || {}).filter(function (k) { return type === "event" ? k === key : (k === key || k.indexOf(key + ":") === 0); });
        var cat = evs.filter(function (e) { return e.key === key || (type === "logsource" && e.key.indexOf(key + ":") === 0); });
        if (!keys.length && !cat.length) return null;
        ctx.entity.label = cat.length === 1 ? cat[0].provider + " " + cat[0].event + ": " + cat[0].title : key;
        ctx.logKeys = keys.length ? keys : [key];
        ctx.techniques = byRules([].concat.apply([], keys.map(function (k) { return ent.logsources[k]; }))).slice(0, 12).map(function (t) { return { id: t, via: "ATT&CK analytics that use " + key }; });
      } else if (type === "os") {
        ctx.entity.label = key;
        ctx.platform = key;
        ctx.techniques = byRules(Object.keys(T).filter(function (t) { return T[t][2].indexOf(key) >= 0 && !T[t][5]; })).slice(0, 12).map(function (t) { return { id: t, via: key + " technique (most detection rules first)" }; });
      }
      return ctx;
    });
  }

  function shardsFor(ctx) {
    if (!ctx._shards) {
      var ids = ctx.techniques.concat(ctx.suggested || []).concat((ctx.extra || []).map(function (t) { return { id: t }; })).map(function (t) { return t.id; });
      ctx._shards = Promise.all(uniq(ids).slice(0, 16).map(D.shard)).then(function (a) { return a.filter(Boolean); });
    }
    return ctx._shards;
  }
  function rulesFor(ctx) {
    return Promise.all([shardsFor(ctx), ctx.cve ? D.cveRules() : Promise.resolve({ cves: {} })]).then(function (r) {
      var out = {}, list = [];
      ((r[1].cves || {})[ctx.cve] || []).forEach(function (x) { if (!out[x.id]) { out[x.id] = 1; list.push(Object.assign({ cveSpecific: true }, x)); } });
      r[0].forEach(function (s) { s.rules.forEach(function (x) { if (!out[x.id]) { out[x.id] = 1; list.push(x); } }); });
      if (ctx.ruleFilter) list = list.filter(ctx.ruleFilter);
      if (ctx.platform) list = list.filter(function (x) { return !(x.platform || []).length || x.platform.join(" ").toLowerCase().indexOf(ctx.platform.toLowerCase()) >= 0; });
      return list;
    });
  }

  // ------------------------------------------------------------------ stage renderers (each returns a Promise of nodes)
  function subject(ctx) { return ctx.cve || ctx.entity.label; }
  function recFacts(ctx) {
    var r = ctx.rec, l = ctx.live;
    return { vendor: r ? r.vendor : l && l.vendor, product: r ? r.product : l && l.product, description: r ? r.description : l && l.description,
             cvss: r ? r.cvss : l && l.cvss, published: r ? r.published : l && l.published, cwes: r ? r.cwes : l && l.cwes };
  }

  function stageEvents(ctx) {
    return Promise.all([D.gi(), D.alerts(), D.incidents(), D.weakness()]).then(function (r) {
      var gi = r[0], alerts = r[1].events || [], out = [], names = [], incH = r[2].cves || {}, cweH = r[3].cwes || {};
      ctx.actors.forEach(function (a) { [a.name].concat(a.aliases || []).forEach(function (n) { if (n && n.length >= 4) names.push(n); }); });
      var rx = names.length ? new RegExp("\\b(" + names.map(function (n) { return n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }).join("|") + ")\\b", "i") : null;
      var docs = [], mentions = [];
      gi.forEach(function (g) {
        var txt = JSON.stringify([g.title, g.summary, g.confirmed_facts, g.reported_claims, g.impact_assessment, g.threatwatch_cves]);
        if (ctx.cve && txt.indexOf(ctx.cve) >= 0) docs.push(g);
        else if (rx && rx.test(txt)) mentions.push({ g: g, name: rx.exec(txt)[1] });
      });
      function giItem(g, why) {
        return li([el("a", { href: "../global-intelligence/assessment.html?id=" + encodeURIComponent(g.id), text: g.title }),
          el("div", { cls: "muted", text: [g.event_date ? "Event " + g.event_date : null, (g.regions || []).join(", "), (g.countries || []).slice(0, 5).join(", "),
            "evidence: " + (g.evidence_status || "unknown"), "priority " + (g.priority || "?"), (g.sources || []).length + " sources", g.last_verified ? "verified " + g.last_verified.slice(0, 10) : null].filter(Boolean).join(" · ") }),
          why ? el("div", { cls: "inv-why", text: why }) : null]);
      }
      out.push(h3("Documented geographic events (AEGIS Global Intelligence)"));
      if (docs.length || mentions.length) {
        out.push(ul(docs.map(function (g) { return giItem(g, "Documents " + ctx.cve + " directly."); })
          .concat(mentions.slice(0, 8).map(function (m) { return giItem(m.g, "Mentions " + m.name + ", linked to this investigation: a name match, so confirm relevance before relying on it."); }))));
      } else {
        out.push(note("No verified Global Intelligence event documents " + subject(ctx) + (names.length ? " or the actors linked to it" : "") + ". No event or map marker is created without one: continue with the vulnerability intelligence in the other stages.", "warn"));
      }
      if (ctx.cve) {
        // AEGIS incident history: incidents that name this CVE, and how its weakness type has been used
        var ih = incH[ctx.cve], f = recFacts(ctx);
        out.push(h3("Recorded cyber incidents (AEGIS incident history)"));
        if (ih && ih.incidents) {
          out.push(el("p", { text: ih.impact }));
          if ((ih.actors || []).length) out.push(muted("Actors named in these incidents: " + ih.actors.slice(0, 6).map(function (a) { return a[0] + " (" + a[1] + ")"; }).join(", ") + "."));
          var smp = (ih.samples || []).slice(0, 6);
          if (smp.length) out.push(ul(smp.map(function (s) {
            return li([s.date + " · ", ext(s.url, s.title), el("div", { cls: "muted", text: [s.type, s.sector, s.status, s.actor].filter(Boolean).join(" · ") })]);
          })));
        } else {
          out.push(muted("No recorded incident names " + ctx.cve + ". Few incident reports name a CVE, so this is an absence of reports, not evidence the CVE is unexploited."));
        }
        var wl = (f.cwes || []).map(function (c) { return cweH[c]; }).filter(Boolean);
        if (wl.length) {
          out.push(h3("How this type of vulnerability has been used"));
          out.push(ul(wl.map(function (w) {
            return li([el("strong", { text: w.cwe + (w.name ? " · " + w.name : "") }), el("div", { text: w.impact }),
              (w.topExploitedVendors || []).length ? el("div", { cls: "muted", text: "Most exploited vendors: " + w.topExploitedVendors.slice(0, 4).map(function (v) { return v[0] + " (" + v[1] + ")"; }).join(", ") }) : null]);
          })));
        }
        var al = alerts.filter(function (a) { return (a.cves || []).indexOf(ctx.cve) >= 0; }).slice(0, 10);
        out.push(h3("AEGIS watchlist alerts"));
        out.push(al.length ? ul(al.map(function (a) {
          return li([el("a", { href: "alerts.html", text: a.title }), el("div", { cls: "muted", text: (a.ts || "").slice(0, 16).replace("T", " ") + " UTC · " + a.level + " · " + a.kind }),
            a.detail ? el("div", { cls: "inv-why", text: a.detail }) : null]);
        })) : muted("No watchlist alert mentions " + ctx.cve + " in the current alert window."));
        var ex = ctx.rec && ctx.rec.exploitation ? ctx.rec.exploitation.sources || [] : [];
        var kev = ctx.rec && ctx.rec.kev, lkev = ctx.live && ctx.live.kev;
        out.push(h3("Documented exploitation reports"));
        var items = ex.map(function (s) { return li([s.source + (s.date ? " · " + s.date : "") + " ", ext(s.url, "source")]); });
        if (!items.length && lkev) items.push(li("CISA KEV (from the CVE List record): " + (lkev.dateAdded || "date not stated")));
        out.push(items.length ? ul(items) : muted("No exploitation report recorded for " + ctx.cve + ". That is an absence of reports, not evidence the CVE is unexploited."));
        if (kev && kev.dateAdded) out.push(muted("CISA added it to KEV on " + kev.dateAdded + (kev.ransomware === "known" ? "; known ransomware use." : ".")));
        var ap = (ctx.rec && ctx.rec.appearsIn) || {};
        if ((ap.briefs || []).length || (ap.months || []).length) {
          out.push(h3("Appears in AEGIS intelligence"));
          out.push(ul((ap.briefs || []).slice(-6).reverse().map(function (d) { return li(el("a", { href: "./#" + d, text: "Daily Brief " + d })); })
            .concat((ap.months || []).slice(-3).reverse().map(function (m) { return li(el("a", { href: "monthly.html#" + m, text: "Monthly Summary " + m })); }))));
        }
      }
      return out;
    });
  }

  function stageActors(ctx) {
    var out = [];
    if (!ctx.actors.length) {
      out.push(note("No source AEGIS uses (MITRE ATT&CK, CTID, CISA) attributes " + subject(ctx) + " to a named threat actor or campaign. Missing attribution is not evidence that no actor is involved.", "warn"));
      return Promise.resolve(out);
    }
    return soft(D.entities(), { software: [] }).then(function (ent) {
      var sw = {}; (ent.software || []).forEach(function (s) { sw[s[0]] = s; });
      out.push(ul(ctx.actors.map(function (a) {
        var tools = (a.software || []).map(function (id) { return sw[id] ? sw[id][1] : null; }).filter(Boolean);
        var showBtn = el("button", { type: "button", cls: "linkbtn", text: "Show on the map" });
        showBtn.addEventListener("click", function () { if (window.TWMap) window.TWMap.focusText(a.name); });
        return li([el("strong", { text: a.name }), " ", chip(a.kind === "campaign" ? "Campaign" : a.kind === "malware" ? "Malware" : a.kind === "tool" ? "Tool" : "Threat actor"), " ", ext(a.url, a.id),
          (a.aliases || []).length ? el("div", { cls: "muted", text: "Also known as: " + a.aliases.slice(0, 8).join(", ") }) : null,
          tools.length ? el("div", { cls: "muted", text: "Malware and tools (ATT&CK): " + tools.slice(0, 12).join(", ") + (tools.length > 12 ? " +" + (tools.length - 12) : "") }) : null,
          ul(a.evidence.slice(0, 3).map(function (e) {
            return li([chip((e.confidence || "unknown") + " confidence", "c-" + (e.confidence || "unknown")), " ", e.why || "", " ", ext(e.url, e.source || "source"),
              e.via ? el("span", { cls: "muted", text: " · via " + e.via }) : null]);
          }), "inv-sub"),
          ctx.cve ? null : showBtn]);
      })));
      out.push(note("Attribution is as recorded by MITRE ATT&CK and the cited sources. AEGIS has not independently verified it; treat moderate and low confidence links as leads, not conclusions.", "info"));
      var hi = ctx.actors.filter(function (a) { return a.evidence.some(function (e) { return e.confidence === "high"; }); }).map(function (a) { return a.name; });
      out.push(h3("Threat profile"));
      out.push(el("p", { text: subject(ctx) + " is linked to " + ctx.actors.length + " actor or campaign record" + (ctx.actors.length === 1 ? "" : "s") +
        (hi.length ? " (high confidence: " + hi.join(", ") + ")" : " (no high-confidence attribution)") + ". Hunt for the techniques in stage 4 and the tools listed above." }));
      return out;
    });
  }

  function roundTrip(page, ctx, stage, step) {
    var q = INV.carry(ctx.cve, stage, S.from, S.ref);
    return page === "validate" ? "validate.html?cve=" + encodeURIComponent(ctx.cve) + "&" + q + (step ? "#pb-step-" + step : "#playbook") : "advisories.html?q=" + encodeURIComponent(ctx.cve) + "&" + q;
  }
  // Link to the validation playbook for any CVE (also from entity hunts), carrying the way back to this investigation.
  function playbookHref(cve, step) {
    var q = S && S.cve ? INV.carry(S.cve, S.stage, S.from, S.ref) : "";
    return "validate.html?cve=" + encodeURIComponent(cve) + (q ? "&" + q : "") + "#pb-step-" + (step || 1);
  }

  /* The playbook's verdicts for this CVE (tw-verdict.js, this browser only): the playbook decides whether the
   * vulnerability is really present; the hunt decides whether it was exploited. */
  function verdictPanel(ctx, where) {
    var V = window.TWVerdict;
    if (!ctx.cve || !V) return null;
    var sum = V.summary(ctx.cve), box = el("section", { cls: "inv-verdict" + (sum.huntNeeded ? " warn" : sum.allClear ? " ok" : "") });
    box.appendChild(h3(where === "validate" ? "Validation verdicts from the playbook" : "Is it really present? Validate before you hunt"));
    if (!sum.total) {
      box.appendChild(el("p", { text: "No verdict is recorded in this browser for " + ctx.cve + ". Run the validation playbook first: it confirms the installed build, the prerequisites and reachability on each asset, so the hunt targets real exposure and scanner false positives are closed." }));
      box.appendChild(el("p", { cls: "inv-actions" }, [el("a", { cls: "btn secondary", href: roundTrip("validate", ctx, S.stage, 1), text: "Open the validation playbook for " + ctx.cve + " →" })]));
      if (where === "validate") box.appendChild(muted("Without a verdict, “no evidence identified” only means the hunt found nothing; it does not tell you whether the assets were exposed."));
      return box;
    }
    box.appendChild(el("p", null, [el("strong", { text: sum.text + ". " }),
      sum.huntNeeded ? "Hunt for exploitation on: " + sum.huntAssets.map(function (x) { return x.asset + " (" + V.verdict(x.verdict)[1].toLowerCase() + (x.urgency ? ", " + x.urgency : "") + ")"; }).join("; ") + "."
        : "Every asset recorded is Not affected: exploitation of " + ctx.cve + " on those assets is not possible as configured, so a CVE-specific hunt there is not needed."]));
    if (sum.huntNeeded && where === "validate") box.appendChild(muted("Use the verdicts to scope the conclusion: a finding applies to the assets you hunted. A Mitigated asset can still have been exploited before the mitigation went in."));
    box.appendChild(el("p", { cls: "inv-actions" }, [el("a", { cls: "btn secondary", href: roundTrip("validate", ctx, S.stage, 4), text: "Review or add verdicts →" })]));
    return box;
  }

  function stageVulns(ctx) {
    var out = [];
    if (!ctx.cve) {
      return D.cveIndex().then(function (ix) {
        var ids = ctx.actors.map(function (a) { return a.id; }), list = [];
        Object.keys(ix.cves || {}).forEach(function (c) { (ix.cves[c] || []).forEach(function (x) { if (ids.indexOf(x.attackId) >= 0) list.push([c, x]); }); });
        if (!list.length) { out.push(note("Pick a CVE to assess exposure. " + (ids.length ? "MITRE ATT&CK records no CVE exploited by " + ctx.entity.label + "." : "Search a CVE ID, or open one from the list below."), "info")); return out; }
        out.push(el("p", { text: "CVEs that MITRE ATT&CK records " + ctx.entity.label + " exploiting:" }));
        out.push(ul(list.slice(0, 30).map(function (x) { return li([el("strong", { text: x[0] }), invBtn(x[0]), validateLink(x[0]), el("div", { cls: "muted", text: trunc(x[1].why, 220) })]); })));
        out.push(muted("Before hunting for one of these, confirm with its validation playbook that the vulnerable build is really installed and reachable on your assets."));
        return out;
      });
    }
    return D.cveIndex().then(function (ix) {
      var f = recFacts(ctx), r = ctx.rec, cv = f.cvss || {};
      out.push(h3("Original CVE"));
      if (!r && !ctx.live) {
        out.push(note(ctx.liveError ? "The official CVE List could not be reached, so the record for " + ctx.cve + " is unavailable right now. Try again later." : ctx.cve + " was not found in the ThreatWatch catalog or the official CVE List. Check the ID.", "warn"));
        return out;
      }
      var facts = [["Product", [f.vendor, f.product].filter(Boolean).join(" ") || "Unknown (not stated by the CVE record)"],
        ["CVSS", cv.score != null ? cv.score + " " + (cv.severity || "") + (cv.vector ? " · " + cv.vector : "") : "Unknown"],
        ["Prerequisites", cv.attackVector ? "Attack vector " + cv.attackVector.toLowerCase() + " · privileges " + String(cv.privileges || "?").toLowerCase() + " · user interaction " + String(cv.userInteraction || "?").toLowerCase() : (cv.vector || "Unknown")],
        ["Weakness", (f.cwes || []).join(", ") || "Unknown"],
        ["Published", f.published || "Unknown"]];
      if (r && r.significance) facts.push(["AEGIS significance", r.significance.tier + (r.significance.trackingSignals && r.significance.trackingSignals.length ? " · signals: " + r.significance.trackingSignals.join(", ") : "")]);
      if (r && r.exploitStatus) facts.push(["Exploitation", r.exploitStatus.reportedExploitation || (r.exploitStatus.kevListed ? "CISA KEV" : "No exploitation reported")]);
      var dl = el("dl", { cls: "inv-facts" });
      facts.forEach(function (x) { dl.appendChild(el("dt", { text: x[0] })); dl.appendChild(el("dd", { text: x[1] })); });
      out.push(dl);
      if (f.description) out.push(el("p", { text: trunc(f.description, 700) }));
      if (!r) out.push(muted("Record fetched live from the official CVE List: this CVE is not in the ThreatWatch catalog, so exploitation and fix data are limited."));
      var aff = (r && r.affected) || [];
      if (aff.length) {
        out.push(h3("Affected products and versions (" + aff.length + (r.affectedTruncated ? "+" : "") + ")"));
        out.push(ul(aff.slice(0, 12).map(function (a) { return li((a.vendor + " " + a.product).replace(/_/g, " ") + (a.versions ? " · " + a.versions : "")); })));
        if (aff.length > 12) out.push(muted("Showing 12 of " + aff.length + ". Vulnerability Validation lists them all."));
      }
      var fixes = ((r && r.fixRefs) || []).concat((r && r.vendorRefs) || []), seen = {};
      fixes = fixes.filter(function (x) { if (!x || seen[x.url]) return false; seen[x.url] = 1; return true; });
      out.push(h3("Vendor fixes and advisories"));
      var adv = ((r && r.vendorAdvisories) || []).slice(0, 8);
      if (fixes.length || adv.length) {
        out.push(ul(fixes.slice(0, 8).map(function (x) { return li([ext(x.url, trunc(x.url.replace(/^https:\/\//, ""), 80)), el("span", { cls: "muted", text: " · " + (x.tags || []).join(", ") })]); })
          .concat(adv.map(function (a) { return li([ext(a.url, (a.publisher || a.source) + " " + (a.id || "")), el("span", { cls: "muted", text: " · " + trunc(a.title, 90) + (a.released ? " · " + a.released.slice(0, 10) : "") })]); }))));
      } else out.push(muted("No vendor fix or advisory is recorded for " + ctx.cve + " yet. Check the vendor directly; do not assume no fix exists."));
      out.push(el("p", { cls: "inv-actions" }, [el("a", { cls: "btn secondary", href: roundTrip("validate", ctx, 3, 1), text: "Validation playbook for " + ctx.cve + " →" }), " ",
        el("a", { cls: "btn secondary", href: roundTrip("advisories", ctx, 3), text: "Security advisories for " + ctx.cve + " →" })]));
      // related CVEs: exploited by the same actors (ATT&CK)
      var ids = ctx.actors.map(function (a) { return a.id; }), rel = {};
      Object.keys(ix.cves || {}).forEach(function (c) {
        if (c === ctx.cve) return;
        (ix.cves[c] || []).forEach(function (x) { if (ids.indexOf(x.attackId) >= 0) (rel[c] = rel[c] || []).push(x.name); });
      });
      var rk = Object.keys(rel);
      out.push(h3("Related CVEs"));
      out.push(rk.length ? ul(rk.slice(0, 15).map(function (c) { return li([el("strong", { text: c }), invBtn(c), validateLink(c), el("span", { cls: "muted", text: " · also exploited by " + uniq(rel[c]).join(", ") + " (MITRE ATT&CK)" })]); }))
        : muted("No related CVE is recorded through a shared actor or campaign."));
      out.push(h3("Exposure assessment"));
      var av = String(cv.attackVector || "").toLowerCase();
      out.push(el("p", { text: "You are exposed only if you run " + ([f.vendor, f.product].filter(Boolean).join(" ") || "the affected product") + " in an affected version" +
        (av === "network" ? " reachable over the network" : av === "local" ? " and an attacker can already run code locally" : av ? " (attack vector: " + av + ")" : "") +
        ". Exposure is not compromise: a vulnerable system is not evidence of an intrusion." }));
      out.push(verdictPanel(ctx, "vulns"));
      return out;
    });
  }
  function validateLink(c) {
    var V = window.TWVerdict, sum = V ? V.summary(c) : null;
    return el("a", { cls: "inv-vlink", href: playbookHref(c, sum && sum.total ? 4 : 1), text: sum && sum.total ? "Validated: " + sum.text.replace(/^.*validated: /, "") : "Validate in your environment" });
  }
  function invBtn(c) {
    var b = INV.button(c, { from: "map", ref: S && S.cve ? S.cve : null, compact: true });
    if (b) b.addEventListener("click", function (e) { e.preventDefault(); open(c, { from: S.from, ref: S.ref }); });
    return b;
  }

  function stageTechniques(ctx) {
    return Promise.all([shardsFor(ctx), soft(D.entities(), null)]).then(function (r) {
      var shards = r[0], out = [];
      var via = {}; ctx.techniques.concat(ctx.suggested || []).forEach(function (t) { via[t.id] = t.via; });
      if (!shards.length) {
        out.push(note("No ATT&CK technique is mapped to " + subject(ctx) + ", and the CVSS vector does not suggest one. Add a technique from the search above, or from an actor's profile.", "warn"));
      }
      if (ctx.suggested && ctx.suggested.length) out.push(note("No published ATT&CK mapping exists for " + ctx.cve + ". The technique below is AEGIS's suggestion from the CVSS vector, labelled as such.", "info"));
      var hyps = [];
      shards.forEach(function (s, i) {
        var procs = {}, cmds = {};
        s.rules.forEach(function (x) { (x.processes || []).forEach(function (p) { procs[p] = (procs[p] || 0) + 1; }); (x.cmd || []).forEach(function (c) { cmds[c] = (cmds[c] || 0) + 1; }); });
        var topP = Object.keys(procs).sort(function (a, b) { return procs[b] - procs[a]; }).slice(0, 8);
        var topC = Object.keys(cmds).sort(function (a, b) { return cmds[b] - cmds[a]; }).slice(0, 6);
        var analytics = [].concat.apply([], s.detection.map(function (d) { return d.analytics; }));
        var logs = uniq([].concat.apply([], analytics.map(function (a) { return a.logSources.map(function (l) { return l.name; }); }))).slice(0, 4);
        out.push(el("section", { cls: "inv-tech" }, [
          el("h3", null, [s.id + " " + s.name + " ", ext(s.url, "ATT&CK")]),
          el("p", { cls: "muted", text: "Tactic: " + (s.tactics.join(", ") || "?") + " · platforms: " + (s.platforms.join(", ") || "?") + (via[s.id] ? " · why here: " + via[s.id] : "") }),
          s.description ? el("p", { text: trunc(s.description, 380) }) : null,
          s.detection.length ? el("p", null, [el("strong", { text: "ATT&CK detection strategies: " })].concat(s.detection.slice(0, 3).map(function (d, j) { return el("span", null, [j ? " · " : "", ext(d.url, d.id + " " + trunc(d.name, 70))]); }))) : muted("ATT&CK publishes no detection strategy for this technique."),
          analytics.length ? el("details", null, [el("summary", { text: "Process ancestry and forensic artifacts (" + analytics.length + " ATT&CK analytics)" }),
            ul(analytics.slice(0, 6).map(function (a) { return li([el("strong", { text: a.platforms.join(", ") + ": " }), a.description || "", " ", ext(a.url, a.id)]); }))]) : null,
          topP.length ? el("p", null, [el("strong", { text: "Process indicators (from detection rules): " }), topP.join(", ")]) : null,
          topC.length ? el("p", null, [el("strong", { text: "Command-line indicators (from rules): " }), el("code", { text: topC.join("  ·  ") })]) : null,
          s.lolbas.length ? el("p", null, [el("strong", { text: "Abusable binaries (LOLBAS): " })].concat(s.lolbas.slice(0, 10).map(function (l, j) { return el("span", null, [j ? ", " : "", ext(l.url, l.name)]); }))) : null
        ]));
        hyps.push("H" + (i + 1) + ". If " + subject(ctx) + " activity reached your environment, " + s.name + " (" + s.id + ", " + (s.tactics[0] || "?") + ") should leave evidence in " +
          (logs.length ? logs.join(", ") : "the logs listed in stage 5") + (topP.length ? "; look for " + topP.slice(0, 3).join(", ") : "") + ".");
      });
      if (ctx.actors.length && r[1]) {
        var more = uniq([].concat.apply([], ctx.actors.map(function (a) {
          if (a.allTechniques) return a.allTechniques;
          var g = (r[1].groups || []).filter(function (x) { return x[0] === a.id; })[0];
          return g ? g[4] : [];
        }))).filter(function (t) { return !shards.some(function (s) { return s.id === t; }); });
        if (more.length) {
          var T = (ctx.hunt && ctx.hunt.techniques) || {};
          out.push(el("details", { cls: "inv-more" }, [el("summary", { text: "Other techniques these actors use (" + more.length + "): add to the hunt" }),
            el("div", { cls: "inv-chips" }, more.slice(0, 60).map(function (t) {
              var b = el("button", { type: "button", cls: "inv-add", text: t + (T[t] ? " " + T[t][0] : "") });
              b.addEventListener("click", function () { ctx.extra = uniq((ctx.extra || []).concat([t])); ctx.techniques.push({ id: t, via: "Added by the analyst from the actor profile" }); ctx._shards = null; renderStage(); });
              return b;
            }))]));
        }
      }
      if (hyps.length) {
        out.push(h3("Hunting hypotheses"));
        out.push(muted("Generated from the ATT&CK mappings above. Each is a question to test, not a finding."));
        out.push(el("ol", { cls: "inv-list" }, hyps.map(function (h) { return el("li", { text: h }); })));
      }
      return out;
    });
  }

  function logRows(ctx) {
    return Promise.all([shardsFor(ctx), D.events()]).then(function (r) {
      var cat = {}; (r[1].events || []).forEach(function (e) { cat[e.key] = e; });
      var rows = {};
      r[0].forEach(function (s) {
        s.detection.forEach(function (d) {
          d.analytics.forEach(function (a) {
            a.logSources.forEach(function (l) {
              var m = /EventCode=(\d+)/.exec(l.channel || ""), key = m ? l.name + ":" + m[1] : l.name;
              if (ctx.logKeys && ctx.logKeys.indexOf(key) < 0 && ctx.logKeys.indexOf(l.name) < 0) return;
              var row = rows[key] = rows[key] || { key: key, name: l.name, channels: [], techniques: [], cat: cat[key] || null, analytics: [] };
              if (l.channel && row.channels.indexOf(l.channel) < 0 && row.channels.length < 4) row.channels.push(l.channel);
              if (row.techniques.indexOf(s.id) < 0) row.techniques.push(s.id);
              if (row.analytics.length < 2 && row.analytics.indexOf(a.url) < 0) row.analytics.push(a.url);
            });
          });
        });
      });
      (ctx.logKeys || []).forEach(function (k) { if (!rows[k] && cat[k]) rows[k] = { key: k, name: k, channels: [], techniques: [], cat: cat[k], analytics: [] }; });
      return Object.keys(rows).map(function (k) { return rows[k]; }).sort(function (a, b) { return (b.cat ? 1 : 0) - (a.cat ? 1 : 0) || b.techniques.length - a.techniques.length; });
    });
  }

  function playbookIndicators(ctx, pb) {
    var p = ctx.cve && ((pb && pb.playbooks) || []).filter(function (x) { return x.cve === ctx.cve; })[0];
    var list = p ? (p.steps || []).filter(function (x) { return x.stage === "detection"; }) : [];
    if (!list.length) return [];
    var out = [h3("Exploitation indicators from the AEGIS-reviewed playbook (" + list.length + ")"),
      muted("Reviewed by " + p.reviewedBy + " on " + p.lastReviewed + " for " + ctx.cve + ". These look for signs of exploitation, so they belong to the hunt; the playbook itself only decides whether the vulnerability is present.")];
    list.forEach(function (x) {
      var pre = el("pre", { cls: "inv-q" }, [el("code", { text: x.cmd })]), cp = el("button", { type: "button", cls: "btn secondary", text: "Copy" });
      cp.addEventListener("click", function () { if (navigator.clipboard) navigator.clipboard.writeText(x.cmd).then(function () { cp.textContent = "Copied"; }); });
      out.push(el("article", { cls: "inv-rule" }, [el("strong", { text: x.title }), pre, cp,
        x.positive ? el("p", null, [el("b", { text: "If found: " }), x.positive]) : null, x.negative ? el("p", { cls: "muted" }, [el("b", { text: "If not found: " }), x.negative]) : null]));
    });
    return out;
  }

  function stageLogs(ctx) {
    return Promise.all([logRows(ctx), ctx.cve ? D.playbooks() : Promise.resolve(null)]).then(function (res) {
      var rows = res[0], out = playbookIndicators(ctx, res[1]);
      if (!rows.length) { out.push(note("No ATT&CK analytic lists a log source for the techniques in this investigation. Add techniques in stage 4, or search a log source or event ID.", "warn")); return out; }
      out.push(muted("From MITRE ATT&CK detection strategies and analytics. Rows marked “Documented” add AEGIS-curated details with the vendor's reference."));
      var tb = el("tbody");
      rows.slice(0, 40).forEach(function (x) {
        var c = x.cat;
        tb.appendChild(el("tr", null, [
          el("td", null, [el("strong", { text: c ? c.provider : x.name }), c ? el("div", { cls: "muted", text: c.channel }) : null]),
          el("td", null, [c ? el("strong", { text: c.event }) : null, c ? el("div", { text: c.title }) : null].concat(x.channels.map(function (ch) { return el("div", { cls: "muted", text: ch }); }))),
          el("td", { text: c ? c.fields.join(", ") : "See the ATT&CK analytic" }),
          el("td", { text: c ? c.prerequisites : "Enable and retain this source; see the analytic" }),
          el("td", { text: c ? c.falsePositives : "Not documented" }),
          el("td", null, [c ? ext(c.reference, "Documented") : null].concat(x.analytics.map(function (u, i) { return el("div", null, [ext(u, "ATT&CK analytic " + (i + 1))]); }))),
          el("td", { cls: "mono", text: x.techniques.join(", ") })
        ]));
      });
      out.push(el("div", { cls: "tbl-wrap" }, [el("table", { cls: "inv-table" }, [
        el("caption", { text: "Log sources and events to collect (" + rows.length + ")" }),
        el("thead", null, [el("tr", null, ["Provider / source", "Channel · event ID / type", "Key fields", "Audit prerequisites", "False positives", "References", "Techniques"].map(function (h) { return el("th", { scope: "col", text: h }); }))]),
        tb])]));
      out.push(h3("Evidence collection plan"));
      var since = ctx.rec && (ctx.rec.exploitation && (ctx.rec.exploitation.sources || [])[0] || {}).date || (ctx.rec && ctx.rec.published) || (ctx.live && ctx.live.published);
      out.push(el("ol", { cls: "inv-list" }, rows.slice(0, 8).map(function (x) {
        var c = x.cat;
        return el("li", { text: "Collect " + (c ? c.provider + " " + c.event + " (" + c.title + ")" : x.name) + (since ? " from " + since + " (earliest exploitation report or publication) to now" : " for the hunt window") +
          (c ? ". Check first: " + c.prerequisites : ".") });
      }).concat([el("li", { text: "Record what you could not collect: missing telemetry means “insufficient telemetry”, not “no evidence”." })])));
      return out;
    });
  }

  function stageHunt(ctx) {
    return Promise.all([rulesFor(ctx), shardsFor(ctx), soft(D.index(), null)]).then(function (r) {
      var rules = r[0], shards = r[1], idx = r[2] || {}, out = [];
      var src = (idx.sources || {});
      if (!rules.length) out.push(note("No published detection rule from the sources AEGIS indexes (" + Object.keys(src).filter(function (k) { return k !== "lolbas" && k !== "atomic"; }).map(function (k) { return src[k].name; }).join(", ") + ") matches this investigation.", "warn"));
      var stale = Object.keys(src).filter(function (k) { return src[k].status !== "ok"; });
      if (stale.length) out.push(note("Stale source data: " + stale.map(function (k) { return src[k].name + " (last updated " + String(src[k].lastSuccess || "never").slice(0, 10) + ")"; }).join("; ") + ".", "warn"));
      var fSrc = el("select", { id: "hf-src", "aria-label": "Rule source" }, [el("option", { value: "", text: "All sources" })].concat(uniq(rules.map(function (x) { return x.source; })).map(function (s) { return el("option", { value: s, text: (src[s] || {}).name || s }); })));
      var fLang = el("select", { id: "hf-lang", "aria-label": "Query language" }, [el("option", { value: "", text: "All languages" })].concat(uniq(rules.map(function (x) { return x.language; })).sort().map(function (s) { return el("option", { value: s, text: s }); })));
      var fPlat = el("select", { id: "hf-plat", "aria-label": "Platform" }, [el("option", { value: "", text: "All platforms" })].concat(uniq([].concat.apply([], rules.map(function (x) { return x.platform || []; }))).sort().map(function (s) { return el("option", { value: s, text: s }); })));
      var fQ = el("input", { type: "search", id: "hf-q", placeholder: "Filter rules", "aria-label": "Filter rules by text" });
      var fCopy = el("label", { cls: "chk" }, [el("input", { type: "checkbox", id: "hf-copy" }), " Copyable logic only"]);
      var list = el("div", { cls: "inv-rules", "aria-live": "polite" });
      var shown = 25, picked = {};
      function view() {
        var s = fSrc.value, l = fLang.value, p = fPlat.value, q = fQ.value.trim().toLowerCase(), c = $("hf-copy") && $("hf-copy").checked;
        return rules.filter(function (x) {
          return (!s || x.source === s) && (!l || x.language === l) && (!p || (x.platform || []).indexOf(p) >= 0) && (!c || x.query) &&
            (!q || (x.title + " " + (x.description || "") + " " + (x.logsource || "")).toLowerCase().indexOf(q) >= 0);
        });
      }
      function draw() {
        list.textContent = "";
        var v = view();
        list.appendChild(el("p", { cls: "muted", text: v.length + " of " + rules.length + " rules · rules its source tagged with this CVE first, then by upstream maturity" }));
        v.slice(0, shown).forEach(function (x) { list.appendChild(ruleCard(x, src, picked)); });
        if (v.length > shown) { var m = el("button", { type: "button", cls: "btn secondary", text: "Show 25 more" }); m.addEventListener("click", function () { shown += 25; draw(); }); list.appendChild(m); }
      }
      [fSrc, fLang, fPlat, fQ].forEach(function (f) { f.addEventListener(f === fQ ? "input" : "change", function () { shown = 25; draw(); }); });
      fCopy.firstChild.addEventListener("change", function () { shown = 25; draw(); });
      var pack = el("button", { type: "button", cls: "btn", text: "Copy hunt package" });
      var dl = el("button", { type: "button", cls: "btn secondary", text: "Download hunt package (.txt)" });
      var msg = el("span", { cls: "muted", role: "status" });
      function packageText() {
        var sel = rules.filter(function (x) { return picked[x.id]; });
        if (!sel.length) sel = view().filter(function (x) { return x.query; }).slice(0, 25);
        var L = ["AEGIS ThreatWatch: defensive hunt package", "Subject: " + subject(ctx), "Generated: " + new Date().toISOString(),
          "These are public detection references. None is validated by AEGIS: test each in your environment, check the prerequisites and expect false positives.", ""];
        sel.forEach(function (x) {
          var s = src[x.source] || {};
          L.push("=".repeat(78), x.title, "Source: " + (s.name || x.source) + " · licence " + (s.licence || "?") + " · " + x.url,
            "Upstream status: " + (x.status || "not stated") + " · language: " + (x.language || "?") + " · techniques: " + (x.techniques || []).join(", "),
            x.prerequisites ? "Prerequisites: " + x.prerequisites : "", (x.falsePositives || []).length ? "False positives: " + x.falsePositives.join("; ") : "",
            "", x.query || "(Logic not republished under this source's licence: open the source link.)", "");
        });
        return L.filter(function (l, i, a) { return l !== "" || a[i - 1] !== ""; }).join("\n");
      }
      pack.addEventListener("click", function () {
        var t = packageText();
        (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(function () { msg.textContent = " Copied."; }, function () { msg.textContent = " Copy blocked by the browser: use Download."; });
      });
      dl.addEventListener("click", function () {
        var a = el("a", { download: "aegis-hunt-" + (ctx.cve || "package") + ".txt" });
        a.href = URL.createObjectURL(new Blob([packageText()], { type: "text/plain" }));
        document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
      });
      out.push(el("div", { cls: "inv-rule-filters" }, [fQ, fSrc, fLang, fPlat, fCopy]));
      out.push(el("p", { cls: "inv-actions" }, [pack, " ", dl, msg]));
      out.push(muted("The package holds the rules you tick (or, if none, the first 25 shown with copyable logic), each with its source, licence, status, prerequisites and false positives."));
      out.push(list);
      draw();
      var at = [].concat.apply([], shards.map(function (s) { return s.atomics.map(function (a) { return [s.id, a]; }); }));
      out.push(h3("Authorised detection validation references (Atomic Red Team)"));
      out.push(at.length ? el("details", null, [el("summary", { text: at.length + " tests for these techniques: run only with authorisation, in a lab or approved test window" }),
        ul(at.slice(0, 30).map(function (x) { return li([el("span", { cls: "mono", text: x[0] + " " }), x[1].name + " (" + x[1].platform + ", " + x[1].executor + ") ", ext(x[1].url, "test")]); }))])
        : muted("No Atomic Red Team test is indexed for these techniques."));
      out.push(h3("Hunting tools and methodology"));
      out.push(ul((idx.references || []).map(function (x) { return li([ext(x.url, x.name), el("span", { cls: "muted", text: " · " + x.use + " · " + x.licence })]); })));
      return out;
    });
  }
  function ruleCard(x, src, picked) {
    var s = src[x.source] || {};
    var cb = el("input", { type: "checkbox", "aria-label": "Include " + x.title + " in the hunt package" });
    cb.checked = !!picked[x.id];
    cb.addEventListener("change", function () { picked[x.id] = cb.checked; });
    var kids = [
      el("div", { cls: "inv-rule-h" }, [cb, " ", ext(x.url, x.title)]),
      el("div", { cls: "inv-rule-m" }, [x.cveSpecific ? chip("Tagged with " + (S && S.cve) + " by its source", "c-high") : null, chip(s.name || x.source), x.language ? chip(x.language) : null,
        chip("Upstream: " + (x.status || "not stated"), /stable|production|published/i.test(x.status || "") ? "c-high" : /experimental/i.test(x.status || "") ? "c-low" : "c-moderate"),
        chip("Not validated by AEGIS", "c-unknown"), x.level ? chip(x.level) : null].concat((x.platform || []).map(function (p) { return chip(p); }))),
      x.description ? el("p", { text: x.description }) : null,
      el("p", { cls: "muted", text: [x.logsource ? "Log source: " + x.logsource : null, (x.techniques || []).length ? "Techniques: " + x.techniques.join(", ") : null, x.author ? "Author: " + x.author : null, x.modified || x.date ? "Updated " + (x.modified || x.date) : null].filter(Boolean).join(" · ") }),
      x.prerequisites ? el("p", { cls: "muted", text: "Prerequisites: " + x.prerequisites }) : null,
      (x.falsePositives || []).length ? el("p", { cls: "muted", text: "False positives: " + x.falsePositives.join("; ") }) : null
    ];
    if (x.query) {
      var pre = el("pre", { cls: "inv-q" }, [el("code", { text: x.query })]);
      var cp = el("button", { type: "button", cls: "linkbtn", text: "Copy query" });
      cp.addEventListener("click", function () { if (navigator.clipboard) navigator.clipboard.writeText(x.query).then(function () { cp.textContent = "Copied"; }); });
      kids.push(el("details", null, [el("summary", { text: "Rule logic (" + (x.language || "query") + ") · " + (s.licence || "") }), pre, cp]));
    } else {
      kids.push(el("p", { cls: "muted", text: "Logic not republished: " + (s.licence || "licence") + " (metadata and link only). Open the source to view it." }));
    }
    return el("article", { cls: "inv-rule" }, kids);
  }

  function stageValidate(ctx) {
    return Promise.all([rulesFor(ctx), logRows(ctx)]).then(function (r) {
      var rules = r[0], rows = r[1], out = [];
      var fp = {}; rules.forEach(function (x) { (x.falsePositives || []).forEach(function (f) { fp[f] = (fp[f] || 0) + 1; }); });
      var topFp = Object.keys(fp).sort(function (a, b) { return fp[b] - fp[a]; }).slice(0, 8);
      var hasIdentity = rows.some(function (x) { return /okta|signin|4624|4625|4768|4769|4776/i.test(x.key); });
      out.push(verdictPanel(ctx, "validate"));
      out.push(h3("Correlate the evidence"));
      out.push(el("ol", { cls: "inv-list" }, [
        "Timeline: put every hit on one UTC timeline from the earliest exploitation report or patch date to now; note gaps in log retention.",
        "Process: check the parent → child chain and command lines of each hit against the hypotheses from stage 4 (unexpected parents, encoded or obfuscated arguments, binaries from user-writable paths).",
        hasIdentity ? "Authentication: tie hits to sign-in events (successful logons after failures, new MFA factors, logons from new locations or at unusual hours)." : "Authentication: check whether the accounts involved show new or unusual sign-ins around the hits.",
        "Network: match process activity to outbound connections and DNS queries (new domains, rare destinations, beaconing intervals).",
        "Scope: search for the same indicators on other hosts before concluding."
      ].map(function (t) { return el("li", { text: t }); })));
      out.push(h3("Assess false positives"));
      out.push(topFp.length ? ul(topFp.map(function (f) { return li(f + (fp[f] > 1 ? " (" + fp[f] + " rules)" : "")); })) : muted("The matching rules list no common false positives; validate each hit against change records and asset owners."));
      out.push(h3("Escalation criteria"));
      out.push(ul(["Escalate immediately: evidence of code execution, credential access or persistence linked to the vulnerable asset.",
        "Escalate within the shift: suspicious activity you cannot explain and cannot rule out with available telemetry.",
        "Close as false positive only with a documented legitimate cause (change ticket, owner confirmation)."].map(li)));
      out.push(h3("Your conclusion (stored only in this browser)"));
      out.push(findingsForm(ctx));
      out.push(note("Exposure is not compromise, and patching is not eradication. Choose the finding the evidence supports; “no evidence identified” is only valid if the telemetry needed was available.", "info"));
      return out;
    });
  }
  function findingsKey(ctx) { return "aegis-inv-findings:" + (ctx.cve || (ctx.entity.type + ":" + ctx.entity.key)); }
  function findingsForm(ctx) {
    var k = findingsKey(ctx), saved = store(k) || {};
    var fs = el("fieldset", { cls: "inv-findings" }, [el("legend", { text: "Finding for " + subject(ctx) })]);
    FINDINGS.forEach(function (f) {
      var r = el("input", { type: "radio", name: "inv-finding", value: f[0] });
      r.checked = saved.finding === f[0];
      r.addEventListener("change", save);
      fs.appendChild(el("label", null, [r, " " + f[1]]));
    });
    var notes = el("textarea", { id: "inv-notes", rows: "4", maxlength: "4000", "aria-label": "Analyst notes", placeholder: "Evidence, hosts checked, telemetry gaps… (kept in this browser only)" });
    notes.value = saved.notes || "";
    notes.addEventListener("input", save);
    var clr = el("button", { type: "button", cls: "linkbtn", text: "Delete my notes for this investigation" });
    clr.addEventListener("click", function () { store(k, null); notes.value = ""; fs.querySelectorAll("input").forEach(function (i) { i.checked = false; }); });
    var stamp = el("span", { cls: "muted", text: saved.updated ? " Last saved " + saved.updated.slice(0, 16).replace("T", " ") + " UTC" : "" });
    function save() {
      var c = fs.querySelector("input:checked");
      var v = { finding: c ? c.value : null, notes: notes.value.slice(0, 4000), updated: new Date().toISOString() };
      store(k, v); stamp.textContent = " Saved " + v.updated.slice(11, 16) + " UTC (this browser only)";
    }
    fs.appendChild(notes);
    fs.appendChild(el("p", { cls: "muted" }, ["Never sent to AEGIS, never put in a link and not part of public intelligence. ", clr, stamp]));
    return fs;
  }

  function stageRemediate(ctx) {
    var prec = ctx.cve && window.TWPrecedent ? window.TWPrecedent.load() : Promise.resolve(null);
    return Promise.all([shardsFor(ctx), prec]).then(function (res) {
      var shards = res[0], pd = res[1];
      var r = ctx.rec, out = [];
      if (pd && pd.ok) {  // why this matters: has the CVE, or its type of vulnerability, been used in recorded attacks?
        var f = recFacts(ctx);
        out.push(window.TWPrecedent.render(window.TWPrecedent.assess(ctx.cve,
          { vendor: f.vendor, product: f.product, cwes: f.cwes || [], kev: (r && r.kev) || (ctx.live && ctx.live.kev) || null }, pd)));
      }
      out.push(h3("Contain"));
      var cv = recFacts(ctx).cvss || {};
      out.push(ul([(String(cv.attackVector || "").toUpperCase() === "NETWORK" ? "Restrict network exposure of affected systems (remove from the internet or limit to trusted sources) until fixed." : "Limit who and what can reach the affected systems until fixed."),
        "Isolate any host with suspicious or confirmed findings from stage 7; preserve memory and disk evidence before rebuilding.",
        "Reset credentials and revoke tokens used on compromised hosts; do not reuse them on clean systems."].map(li)));
      out.push(h3("Vendor-confirmed fixes"));
      var fixes = ((r && r.fixRefs) || []).concat(((r && r.vendorRefs) || []).filter(function (x) { return (x.tags || []).some(function (t) { return /Patch|Vendor Advisory|Mitigation/i.test(t); }); }));
      var seen = {}; fixes = fixes.filter(function (x) { if (seen[x.url]) return false; seen[x.url] = 1; return true; });
      if (!ctx.cve) out.push(muted("Open a CVE to see its vendor fixes."));
      else if (fixes.length) out.push(ul(fixes.slice(0, 8).map(function (x) { return li([ext(x.url, trunc(x.url.replace(/^https:\/\//, ""), 90)), el("span", { cls: "muted", text: " · " + (x.tags || []).join(", ") })]); })));
      else out.push(note("No vendor-confirmed fix is recorded for " + ctx.cve + ". Check the vendor's advisory and apply the mitigations below; do not mark it fixed without the vendor's confirmation.", "warn"));
      if (r && r.kev && r.kev.requiredAction) out.push(el("p", null, [el("strong", { text: "CISA KEV required action" + (r.kev.dueDate ? " (federal due date " + r.kev.dueDate + "): " : ": ") }), r.kev.requiredAction]));
      if (ctx.cve) out.push(el("p", { cls: "inv-actions" }, [el("a", { cls: "btn secondary", href: roundTrip("advisories", ctx, 8), text: "Advisories and fixed versions →" }), " ",
        el("a", { cls: "btn secondary", href: roundTrip("validate", ctx, 8, 5), text: "Verify remediation (playbook step 5) →" })]));
      out.push(h3("Compensating controls (ATT&CK mitigations)"));
      var mit = {}; shards.forEach(function (s) { s.mitigations.forEach(function (m) { (mit[m.id] = mit[m.id] || { m: m, t: [] }).t.push(s.id); }); });
      var mk = Object.keys(mit);
      out.push(mk.length ? ul(mk.slice(0, 12).map(function (k) { var m = mit[k].m; return li([ext(m.url, m.id + " " + m.name), el("span", { cls: "muted", text: " · for " + mit[k].t.join(", ") }), m.how ? el("div", { cls: "inv-why", text: trunc(m.how, 240) }) : null]); }))
        : muted("ATT&CK lists no mitigation for the techniques in this investigation."));
      out.push(h3("Recover and verify"));
      out.push(ul(["Rebuild compromised hosts from known-good images rather than cleaning them.",
        "After patching, confirm the fixed build is running with playbook step 5 (same checks as before, restart or redeploy verified) and re-run the stage 6 hunt: patching is not eradication, and persistence planted before the fix survives it.",
        "Document the response plan: what was fixed, what was contained, what remains at risk and who owns it."].map(li)));
      return out;
    });
  }

  function stageMonitor(ctx) {
    return Promise.all([ctx.cve ? D.epss() : Promise.resolve({ scores: {} }), soft(D.index(), {}), rulesFor(ctx)]).then(function (res) {
      var r = ctx.rec, e = (res[0].scores || {})[ctx.cve], idx = res[1] || {}, rules = res[2], out = [];
      out.push(h3("Current signals"));
      if (ctx.cve) {
        var kev = r ? !!(r.kev && r.kev.dateAdded) : !!(ctx.live && ctx.live.kev);
        out.push(ul([
          "CISA KEV: " + (kev ? "listed" : "not listed"),
          "EPSS: " + (e ? pct(e[0]) + " probability of exploitation in 30 days (" + pct(e[1]) + " percentile, " + (res[0].date || "") + ")" : "not available"),
          "AEGIS significance: " + (r && r.significance ? r.significance.tier : "not scored (not in the catalog)"),
          "Exploitation reports: " + (r && r.exploitation ? (r.exploitation.sources || []).length : 0),
          "Detection rules indexed: " + rules.length
        ].map(li)));
      } else out.push(ul(["Detection rules indexed for this hunt: " + rules.length].map(li)));
      out.push(h3("Reassessment triggers"));
      var t = [];
      if (ctx.cve) {
        if (!(r && r.kev && r.kev.dateAdded)) t.push("The CVE is added to CISA KEV or another source reports exploitation.");
        if (!e || e[0] < 0.1) t.push("EPSS rises above 10%.");
        if (!(r && r.exploitStatus && r.exploitStatus.publicExploitReference)) t.push("Public exploit or proof-of-concept code is published.");
        t.push("The vendor revises the advisory, affected versions or fix.");
      }
      t.push("A new actor, campaign or event is linked in MITRE ATT&CK or AEGIS Global Intelligence.");
      t.push("New or updated detection rules for these techniques (the hunt dataset refreshes twice a day).");
      t.push("Any hunt hit, or a new asset running the affected product.");
      out.push(ul(t.map(li)));
      out.push(h3("Recurring hunts"));
      var stable = rules.filter(function (x) { return /stable|production/i.test(x.status || "") && x.query; }).slice(0, 8);
      out.push(stable.length ? el("div", null, [muted("Mature rules with copyable logic to schedule (weekly is a reasonable start; tune to your noise):"), ul(stable.map(function (x) { return li([ext(x.url, x.title), el("span", { cls: "muted", text: " · " + x.language })]); }))])
        : muted("No mature, copyable rule matches; schedule the stage 6 queries you validated."));
      out.push(h3("Stay informed"));
      out.push(ul([li([el("a", { href: "alerts.html", text: "Watchlist alerts" }), " (and ", el("a", { href: "data/watch/alerts.xml", text: "RSS" }), ")"]),
        li([el("a", { href: "./", text: "Daily Brief" }), ", updated at 7:00 AM and 7:00 PM ET"]),
        idx.generatedAt ? li("Hunt dataset generated " + idx.generatedAt.slice(0, 16).replace("T", " ") + " UTC" + (idx.stale ? " (some sources stale: see stage 6)" : "")) : null]));
      return out;
    });
  }

  var RENDER = [stageEvents, stageActors, stageVulns, stageTechniques, stageLogs, stageHunt, stageValidate, stageRemediate, stageMonitor];

  // ------------------------------------------------------------------ chrome: header, stage nav, panel
  function setUrl(push) {
    var p = new URLSearchParams();
    if (S.cve) p.set("investigate", S.cve); else p.set("hunt", S.entity.type + ":" + S.entity.key);
    p.set("stage", String(S.stage));
    if (S.from) p.set("from", S.from);
    if (S.ref) p.set("ref", S.ref);
    var url = location.pathname + "?" + p.toString();
    if (push) history.pushState({ inv: true }, "", url); else history.replaceState({ inv: true }, "", url);
  }

  function renderHeader(ctx) {
    var h = $("inv-head"); h.textContent = "";
    var f = ctx.cve ? recFacts(ctx) : {}, r = ctx.rec;
    var chips = [];
    if (ctx.cve) {
      if (f.vendor || f.product) chips.push(chip([f.vendor, f.product].filter(Boolean).join(" ")));
      if (r && r.significance) chips.push(chip("Significance: " + r.significance.tier, "t-" + r.significance.tier.split(" ")[0].toLowerCase()));
      if ((r && r.kev && r.kev.dateAdded) || (ctx.live && ctx.live.kev)) chips.push(chip("CISA KEV", "c-high"));
      if (f.cvss && f.cvss.score != null) chips.push(chip("CVSS " + f.cvss.score));
      if (!r && ctx.live) chips.push(chip("Live CVE List record"));
      if (window.TWVerdict) { var vs = window.TWVerdict.summary(ctx.cve); chips.push(chip(vs.total ? "Validation: " + vs.text.replace(/^.*validated: /, vs.total + " asset" + (vs.total > 1 ? "s" : "") + " · ") : "Not validated yet", vs.cls)); }
    } else chips.push(chip(ENTITY[ctx.entity.type].label));
    var back = S.from ? INV.returnUrl(S.from, S.ref, S.cve) : null;
    var print = el("button", { type: "button", cls: "btn secondary", text: "Print report" });
    print.addEventListener("click", printReport);
    var clear = el("button", { type: "button", cls: "btn secondary", text: "Clear investigation" });
    clear.addEventListener("click", function () { close(true); });
    h.appendChild(el("div", { cls: "inv-title" }, [el("span", { cls: "eyebrow", text: "Investigation" }), el("h2", { id: "inv-h", text: ctx.cve ? ctx.cve : ctx.entity.label })].concat(chips)));
    h.appendChild(el("div", { cls: "inv-head-actions" }, [back ? el("a", { cls: "btn secondary", href: back, text: "← Return to " + INV.ORIGINS[S.from].label }) : null, print, clear]));
  }

  function renderNav() {
    var nav = $("inv-stages"); nav.textContent = "";
    var ol = el("ol");
    STAGES.forEach(function (st, i) {
      var b = el("button", { type: "button", cls: "inv-step", "data-stage": String(i + 1), "aria-current": S.stage === i + 1 ? "step" : null,
                             tabindex: S.stage === i + 1 ? "0" : "-1", title: st.title }, [el("span", { cls: "n", text: String(i + 1).padStart(2, "0") }), el("span", { cls: "l", text: st.label })]);
      b.addEventListener("click", function () { go(i + 1, true); });
      b.addEventListener("keydown", function (e) {
        var k = e.key, to = k === "ArrowRight" || k === "ArrowDown" ? i + 2 : k === "ArrowLeft" || k === "ArrowUp" ? i : k === "Home" ? 1 : k === "End" ? 9 : null;
        if (to && to >= 1 && to <= 9) { e.preventDefault(); go(to, true); var nb = nav.querySelector('[data-stage="' + to + '"]'); if (nb) nb.focus(); }
      });
      ol.appendChild(el("li", null, [b]));
    });
    nav.appendChild(ol);
  }

  var renderSeq = 0;
  function renderStage(focus) {
    var n = S.stage, st = STAGES[n - 1], p = $("inv-panel"), seq = ++renderSeq;
    p.textContent = "";
    p.appendChild(el("h2", { id: "inv-stage-h", tabindex: "-1", text: String(n).padStart(2, "0") + " · " + st.title }));
    p.appendChild(el("p", { cls: "inv-output" }, [el("strong", { text: "Output: " }), st.output]));
    var body = el("div", { cls: "inv-body" }, [muted("Loading…")]);
    p.appendChild(body);
    var prev = el("button", { type: "button", cls: "btn secondary", text: "← Previous", disabled: n === 1 });
    var next = el("button", { type: "button", cls: "btn secondary", text: "Next →", disabled: n === 9 });
    prev.addEventListener("click", function () { go(n - 1, true); });
    next.addEventListener("click", function () { go(n + 1, true); });
    p.appendChild(el("div", { cls: "inv-prevnext" }, [prev, el("span", { cls: "muted", text: "Stage " + n + " of 9 · stages can be visited in any order" }), next]));
    RENDER[n - 1](S.ctx).then(function (nodes) {
      if (seq !== renderSeq) return;
      body.textContent = "";
      nodes.forEach(function (x) { if (x) body.appendChild(x); });
      if (focus) $("inv-stage-h").focus();
    }).catch(function (e) {
      if (seq !== renderSeq) return;
      body.textContent = "";
      body.appendChild(note("This stage's data could not be loaded (" + (e && e.message ? e.message : "network error") + "). The other stages still work.", "warn"));
    });
  }

  function go(n, push) {
    if (!S || n < 1 || n > 9) return;
    S.stage = n;
    setUrl(push);
    renderNav();
    renderStage(true);
  }

  function show(on) {
    $("inv").hidden = !on;
    document.body.classList.toggle("investigating", on);
  }

  // Open an investigation of a CVE (or entity). opts: {stage, from, ref, push}
  function open(cve, opts) {
    opts = opts || {};
    var c = INV.canon(cve);
    if (!c) return;
    start({ cve: c }, opts);
  }
  function openEntity(type, key, opts) { start({ entity: { type: type, key: key } }, opts || {}); }

  function start(what, opts) {
    var stage = INV.cleanStage(opts.stage) || (what.cve ? 1 : ENTITY[what.entity.type].stage);
    S = { cve: what.cve || null, entity: what.entity || null, stage: stage, from: INV.cleanFrom(opts.from), ref: INV.cleanRef(opts.ref), ctx: null };
    var mine = S;
    show(true);
    $("inv-head").textContent = ""; $("inv-head").appendChild(muted("Loading " + (what.cve || what.entity.key) + "…"));
    $("inv-stages").textContent = ""; $("inv-panel").textContent = "";
    setUrl(opts.push !== false);
    document.title = (what.cve || what.entity.key) + " investigation | Aegis ThreatWatch";
    var p = what.cve ? loadCve(what.cve) : loadEntity(what.entity.type, what.entity.key);
    p.then(function (ctx) {
      if (S !== mine) return;
      if (!ctx) {
        $("inv-head").textContent = "";
        $("inv-head").appendChild(note("No hunt data matches “" + what.entity.key + "”. Try another search.", "warn"));
        return;
      }
      S.ctx = ctx;
      renderHeader(ctx); renderNav(); renderStage(false);
      if (window.TWMap) window.TWMap.ready.then(function (ok) {
        if (!ok || S !== mine) return;
        if (S.cve) window.TWMap.focusCve(S.cve);
        else if (ctx.actors.length) window.TWMap.focusText(ctx.actors[0].name);
        else if (ctx.entity.type === "technique") window.TWMap.focusText(ctx.entity.key);
      });
      if (opts.push !== false) $("inv").scrollIntoView({ block: "start" });
    }).catch(function (e) {
      if (S !== mine) return;
      $("inv-head").textContent = "";
      $("inv-head").appendChild(note("The investigation data could not be loaded (" + (e && e.message ? e.message : "network error") + "). Reload to try again.", "warn"));
    });
  }

  function close(push) {
    S = null;
    show(false);
    if (push) history.pushState({}, "", location.pathname);
    document.title = "Threat Relationship Explorer | Aegis ThreatWatch";
    if (window.TWMap) window.TWMap.ready.then(function (ok) { if (ok) window.TWMap.clear(); });
  }

  function fromUrl() {
    var p = new URLSearchParams(location.search), inv = p.get("investigate"), hunt = p.get("hunt");
    var opts = { stage: p.get("stage"), from: p.get("from"), ref: p.get("ref"), push: false };
    if (inv != null) {
      var c = INV.canon(inv);
      if (!c) { show(true); $("inv-head").textContent = ""; $("inv-stages").textContent = ""; $("inv-panel").textContent = ""; $("inv-head").appendChild(note("“" + trunc(inv, 40) + "” is not a valid CVE ID (format CVE-YYYY-NNNN). Nothing was loaded.", "warn")); return; }
      if (S && S.cve === c && S.ctx) { S.stage = INV.cleanStage(opts.stage) || 1; renderNav(); renderStage(false); return; }
      open(c, opts);
    } else if (hunt) {
      var i = hunt.indexOf(":"), type = hunt.slice(0, i), key = hunt.slice(i + 1);
      if (!ENTITY[type] || !ENTITY[type].re.test(key)) { show(true); $("inv-head").textContent = ""; $("inv-head").appendChild(note("That search link is not valid.", "warn")); return; }
      if (S && S.entity && S.entity.type === type && S.entity.key === key && S.ctx) { S.stage = INV.cleanStage(opts.stage) || ENTITY[type].stage; renderNav(); renderStage(false); return; }
      openEntity(type, key, opts);
    } else if (S) close(false);
  }

  // ------------------------------------------------------------------ printable report
  function printReport() {
    if (!S || !S.ctx) return;
    var box = $("inv-print"); box.textContent = "";
    box.appendChild(el("h1", { text: "AEGIS investigation report: " + subject(S.ctx) }));
    box.appendChild(el("p", { text: "Generated " + new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC from AEGIS ThreatWatch public intelligence (" + location.origin + location.pathname + ")." }));
    box.appendChild(el("p", { cls: "inv-print-note", text: "Part A is public intelligence, with its sources. Part B is the analyst's own findings, kept in this browser and not verified by AEGIS." }));
    box.appendChild(el("h2", { text: "Part A · Public intelligence" }));
    var parts = STAGES.map(function (st, i) { return RENDER[i](S.ctx).catch(function () { return [note("Unavailable when printed.", "warn")]; }); });
    Promise.all(parts).then(function (all) {
      all.forEach(function (nodes, i) {
        var sec = el("section", { cls: "inv-print-stage" }, [el("h2", { text: String(i + 1).padStart(2, "0") + " · " + STAGES[i].title }), el("p", { cls: "inv-output", text: "Output: " + STAGES[i].output })]);
        nodes.forEach(function (n) { if (n) sec.appendChild(n); });
        sec.querySelectorAll("details").forEach(function (d) { d.open = true; });
        sec.querySelectorAll("button, input[type=search], select, .inv-rule-filters, .inv-actions, fieldset").forEach(function (x) { x.remove(); });
        box.appendChild(sec);
      });
      var f = store(findingsKey(S.ctx)) || {};
      var lab = (FINDINGS.filter(function (x) { return x[0] === f.finding; })[0] || [null, "Not recorded"])[1];
      box.appendChild(el("section", { cls: "inv-print-findings" }, [el("h2", { text: "Part B · Analyst findings (not public intelligence)" }),
        el("p", null, [el("strong", { text: "Finding: " }), lab]), el("p", { cls: "pre", text: f.notes || "No notes recorded." }),
        f.updated ? el("p", { cls: "muted", text: "Last edited " + f.updated.slice(0, 16).replace("T", " ") + " UTC in this browser." }) : null,
        S.ctx.cve && window.TWVerdict ? el("p", null, [el("strong", { text: "Validation verdicts (playbook): " }), window.TWVerdict.summary(S.ctx.cve).records.map(function (x) {
          return x.asset + " — " + window.TWVerdict.verdict(x.verdict)[1] + (x.build ? ", build " + x.build : "") + (x.urgency ? ", " + x.urgency : "") + ", " + x.date; }).join("; ") || "None recorded."]) : null]));
      document.body.classList.add("inv-printing");
      window.print();
    });
  }
  window.addEventListener("afterprint", function () { document.body.classList.remove("inv-printing"); $("inv-print").textContent = ""; });

  // ------------------------------------------------------------------ hunt search (nine categories)
  var CATS = [["", "All categories"], ["cve", "CVE identifier"], ["actor", "Threat actor / malware"], ["technique", "ATT&CK technique"], ["process", "Executable / process"],
              ["cmd", "Command-line pattern"], ["event", "Windows event ID / log event"], ["logsource", "Log source"], ["os", "Operating system"], ["tactic", "Attack tactic"]];
  var OS = ["Windows", "Linux", "macOS", "ESXi", "Network Devices", "Containers", "IaaS", "SaaS", "Identity Provider", "Office Suite"];
  function searchIndex() {
    return Promise.all([D.index(), D.entities(), D.events()]).then(function (r) { return { idx: r[0], ent: r[1], evs: r[2].events || [] }; });
  }
  function searchAll(q, cat, plat, tac, X) {
    var out = [], ql = q.toLowerCase(), T = X.idx.techniques || {};
    function add(type, key, label, detail, score) { if (!cat || cat === type || (cat === "actor" && type === "software")) out.push({ type: type, key: key, label: label, detail: detail, score: score }); }
    function sc(text) { text = String(text || "").toLowerCase(); return text === ql ? 3 : text.indexOf(ql) === 0 ? 2 : text.indexOf(ql) >= 0 ? 1 : 0; }
    function techOk(t) { return T[t] && (!plat || T[t][2].indexOf(plat) >= 0) && (!tac || T[t][1].indexOf(tac) >= 0); }
    if (!ql) return out;
    if (INV.canon(q)) add("cve", INV.canon(q), INV.canon(q), "Open the investigation for this CVE", 9);
    else if (/^cve-\d{4}-?\d*$/i.test(q)) add("cve", null, q.toUpperCase(), "Type the full ID, e.g. CVE-2021-44228", 0);
    var tq = q.toUpperCase();
    Object.keys(T).forEach(function (t) {
      var s = t === tq ? 5 : t.indexOf(tq) === 0 && /^T\d/.test(tq) ? 3 : sc(T[t][0]);
      if (s && techOk(t)) add("technique", t, t + " " + T[t][0], T[t][1].join(", ") + " · " + T[t][3] + " rules", s);
    });
    (X.idx.tactics || []).forEach(function (t) { var s = Math.max(sc(t.name), sc(t.id), sc(t.short)); if (s && (!tac || tac === t.name)) add("tactic", t.short, t.name + " (" + t.id + ")", "Attack tactic", s); });
    (X.ent.groups || []).forEach(function (g) { var s = Math.max(sc(g[1]), sc(g[0]), Math.max.apply(null, g[2].map(sc).concat([0])) && 1); if (s) add("actor", g[0], g[1] + " (" + g[0] + ")", g[2].length ? "aka " + g[2].slice(0, 4).join(", ") : "Threat group", s + 1); });
    (X.ent.software || []).forEach(function (g) { var s = Math.max(sc(g[1]), sc(g[0]), Math.max.apply(null, g[3].map(sc).concat([0])) && 1); if (s) add("software", g[0], g[1] + " (" + g[0] + ")", g[2] === "malware" ? "Malware family" : "Tool", s); });
    Object.keys(X.ent.processes || {}).forEach(function (p) { var s = sc(p); if (s && (!plat || plat === "Windows" || !/\.exe$/.test(p))) add("process", p, p, X.ent.processes[p].rules + " rules · " + X.ent.processes[p].t.length + " techniques" + (X.ent.processes[p].lolbas ? " · LOLBAS" : ""), s); });
    if (ql.length >= 3) Object.keys(X.ent.cmd || {}).forEach(function (c) { if (c.indexOf(ql) >= 0) add("cmd", ql, "Command line contains “" + q + "”", "e.g. " + c, 1); });
    var num = /^\d{1,5}$/.test(q);
    X.evs.forEach(function (e) {
      var s = num ? (e.event === q ? 5 : 0) : Math.max(sc(e.title), sc(e.key), sc(e.provider) && 1);
      if (s && (!plat || e.platform.indexOf(plat) >= 0)) add("event", e.key, e.provider + " " + e.event, e.title + " · " + e.platform, s);
    });
    Object.keys(X.ent.logsources || {}).forEach(function (k) {
      var base = k.replace(/:\d+$/, ""), s = num ? (k.split(":").pop() === q && /:\d+$/.test(k) ? 4 : 0) : sc(base);
      if (s && !X.evs.some(function (e) { return e.key === k; })) add(num ? "event" : "logsource", num ? k : base, num ? k : base, (X.ent.logsources[k] || []).length + " techniques (ATT&CK analytics)", s);
    });
    OS.forEach(function (o) { var s = sc(o); if (s && (!plat || plat === o)) add("os", o, o, "Techniques for this platform", s); });
    var seen = {};
    out = out.filter(function (x) { var k = x.type + "|" + x.key; if (seen[k]) return false; seen[k] = 1; return true; });
    out.sort(function (a, b) { return b.score - a.score || a.label.localeCompare(b.label); });
    return out;
  }
  function initSearch() {
    var box = $("hunt-search");
    if (!box) return;
    var q = $("hs-q"), cat = $("hs-cat"), plat = $("hs-plat"), tac = $("hs-tac"), res = $("hs-results"), X = null, t;
    CATS.forEach(function (c) { cat.appendChild(el("option", { value: c[0], text: c[1] })); });
    OS.forEach(function (o) { plat.appendChild(el("option", { value: o, text: o })); });
    function load() { if (!X) X = searchIndex().then(function (x) { (x.idx.tactics || []).forEach(function (tt) { tac.appendChild(el("option", { value: tt.name, text: tt.name })); }); return x; }); return X; }
    function run() {
      var v = q.value.trim();
      if (!v) { res.textContent = ""; return; }
      load().then(function (x) {
        if (q.value.trim() !== v) return;
        var hits = searchAll(v, cat.value, plat.value, tac.value, x);
        res.textContent = "";
        res.appendChild(el("p", { cls: "muted", role: "status", text: hits.length ? hits.length + " match" + (hits.length === 1 ? "" : "es") + (hits.length > 30 ? " (showing 30)" : "") : "No match. Try a CVE ID, actor, technique ID (T1059.001), event ID (4688), process (powershell.exe), log source (Sysmon, Okta) or tactic." }));
        res.appendChild(el("ul", { cls: "hs-list" }, hits.slice(0, 30).map(function (h) {
          var b = el("button", { type: "button", cls: "hs-hit", disabled: !h.key }, [el("span", { cls: "hs-type", text: (h.type === "software" ? "Malware / tool" : (CATS.filter(function (c) { return c[0] === h.type; })[0] || [0, h.type])[1]) }),
            el("strong", { text: h.label }), el("span", { cls: "muted", text: h.detail })]);
          b.addEventListener("click", function () {
            if (h.type === "cve") open(h.key, { from: null });
            else openEntity(h.type, h.key, {});
          });
          return el("li", null, [b]);
        })));
      }).catch(function () { res.textContent = ""; res.appendChild(note("Hunt search data could not be loaded.", "warn")); });
    }
    q.addEventListener("focus", load);
    q.addEventListener("input", function () { clearTimeout(t); t = setTimeout(run, 160); });
    [cat, plat, tac].forEach(function (s) { s.addEventListener("change", run); });
    $("hs-form").addEventListener("submit", function (e) { e.preventDefault(); run(); var first = res.querySelector(".hs-hit:not([disabled])"); if (first) first.focus(); });
  }

  // ------------------------------------------------------------------ boot
  window.TWHunt = { open: function (cve, o) { open(cve, o || {}); }, openEntity: openEntity, close: close, searchAll: searchAll, STAGES: STAGES };
  window.addEventListener("popstate", fromUrl);
  initSearch();
  fromUrl();
})();
