/* Aegis ThreatWatch — Vulnerability Validation (Phase 1, read-only).
 * Reads only public generated JSON. Never scans. No innerHTML with data.
 */
(function () {
  "use strict";
  var PAGE = 50, STALE_HOURS = 36;
  var CVE_RE = /^CVE-\d{4}-\d{4,}$/;
  var idx = null, F = null, epss = { scores: {} }, status = null, page = 0, last = [];
  var $ = function (id) { return document.getElementById(id); };

  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === "text") n.textContent = attrs[k]; else if (k === "cls") n.className = attrs[k]; else n.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c != null && c !== false) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return n;
  }
  function safeHref(u) { return typeof u === "string" && /^https:\/\/[^\s"'<>]+$/.test(u) ? u : null; }
  function link(u, t) { var h = safeHref(u); return h ? el("a", { href: h, rel: "noopener noreferrer", text: t || h }) : document.createTextNode(t || ""); }
  function getJSON(u) { return fetch(u, { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }); }
  function pct(v) { return (v * 100).toFixed(v >= 0.995 ? 1 : 0) + "th"; }
  function fmtTime(iso) {
    try { return new Date(iso).toLocaleString("en-US", { timeZone: "America/New_York", dateStyle: "medium", timeStyle: "short" }) + " ET"; }
    catch (e) { return iso; }
  }
  function pocSummary(p) {
    var parts = [];
    if ((p.metasploit || []).length) parts.push(p.metasploit.length + " Metasploit");
    if ((p.exploitdb || []).length) parts.push(p.exploitdb.length + " Exploit-DB");
    if (p.githubTotal) parts.push(p.githubTotal + " GitHub");
    if ((p.vulncheckXdb || []).length) parts.push(p.vulncheckXdb.length + " VulnCheck XDB");
    if ((p.nvdTagged || []).length) parts.push(p.nvdTagged.length + " NVD-tagged");
    return parts.join(" · ") || "Reported";
  }
  function unknown(v) { return v == null || v === "" ? "Unknown" : String(v); }
  function row(r) { var o = {}; F.forEach(function (f, i) { o[f] = r[i]; }); return o; }
  // significance tiers (validation/scoring.json): Emerging and higher are "tracked"
  var TRACKED = { "Critical": 1, "High": 1, "Emerging": 1 }, scoring = null;
  var TIER_CLS = { "Critical": "t-crit", "High": "t-high", "Emerging": "t-emerg", "Watch": "t-watch", "Ledger only": "t-ledger" };
  function tierChip(t) { return t ? el("span", { cls: "chip tier " + (TIER_CLS[t] || ""), text: t }) : el("span", { cls: "muted", text: "Not scored" }); }
  function floorText(id) {
    var f = scoring && (scoring.floors || []).filter(function (x) { return x.id === id; })[0];
    return f ? f.description.split(". ")[0].replace(/\.$/, "") : id;
  }
  function ep(cve) { var s = epss.scores[cve]; return s ? { score: s[0], percentile: s[1] } : null; }

  // ------------------------------------------------------------------ routing
  function current() { var p = new URLSearchParams(location.search); return (p.get("cve") || "").trim().toUpperCase(); }
  function go(cve, push) {
    var url = cve ? "?cve=" + encodeURIComponent(cve) : location.pathname;
    if (push) history.pushState({ cve: cve }, "", url);
    route();
  }
  window.addEventListener("popstate", route);
  function route() {
    var c = current();
    if (c) { $("vv-search-view").hidden = true; $("vv-filters").hidden = true; $("vv-detail").hidden = false; showDetail(c); }
    else { $("vv-detail").hidden = true; $("vv-search-view").hidden = false; $("vv-filters").hidden = false; document.title = "Vulnerability Validation | Aegis ThreatWatch"; }
  }

  // ------------------------------------------------------------------ search
  function filtered(ignoreTier) {
    if (!idx) return [];
    var tierSel = ignoreTier || F.indexOf("tier") < 0 ? "" : $("vf-tier").value;
    var q = $("vv-q").value.trim().toLowerCase(), sev = $("vf-sev").value, minE = parseFloat($("vf-epss").value) || 0,
        kev = $("vf-kev").checked, det = $("vf-det").checked, exp = $("vf-exp").checked,
        zd = $("vf-zd").checked, itw = $("vf-itw").checked, att = $("vf-att").checked,
        adv = $("vf-adv").checked, vonly = $("vf-vonly").checked, nw = $("vf-new") && $("vf-new").checked;
    var toks = q.replace(/[_:]+/g, " ").split(/\s+/).filter(Boolean);   // every word must match (order-free)
    return idx.items.filter(function (r) {
      var o = row(r);
      if (toks.length) {
        var hay = (o.cve + " " + o.vendor + " " + o.product + " " + (o.aka || "")).toLowerCase().replace(/[_:]+/g, " ");
        for (var i = 0; i < toks.length; i++) if (hay.indexOf(toks[i]) < 0) return false;
      }
      if (tierSel === "tracked" ? !TRACKED[o.tier] : tierSel && o.tier !== tierSel) return false;
      if (adv && !o.vendorAdv) return false;
      if (vonly && o.vendorAdv !== 2) return false;
      if (sev === "NONE" ? o.severity : sev && o.severity !== sev) return false;
      if (kev && !o.kev) return false;
      if (det && !o.detection) return false;
      if (exp && !(o.poc || o.exploitRef)) return false;
      if (zd && !o.zeroDay) return false;
      if (itw && !(o.itw || o.kev)) return false;
      if (att && !o.attack) return false;
      if (nw && !isNew(o)) return false;
      if (minE) { var e = ep(o.cve); if (!e || e.percentile < minE) return false; }
      return true;
    });
  }
  // "Newly exploited": first reported exploited (KEV date added or earliest dated report) within 7 days of
  // the catalog build, measured on the data's own clock so a stale page never calls old news new.
  var NEW_DAYS = 7;
  function newSince() {
    var g = idx && idx.generatedAt ? new Date(idx.generatedAt) : new Date();
    return new Date(g.getTime() - NEW_DAYS * 864e5).toISOString().slice(0, 10);
  }
  function isNew(o) { return !!(o.exploitedAt && o.exploitedAt >= newSince()); }
  // column sorting: click a header to sort, click again to reverse. Unknown values always sort last.
  // Until a header is clicked, newly exploited CVEs are pinned to the top (most recent first).
  var sortKey = "published", sortDir = -1, userSorted = false;
  var TIER_RANK = { "Critical": 5, "High": 4, "Emerging": 3, "Watch": 2, "Ledger only": 1 };
  function sortVal(o, k) {
    switch (k) {
      case "cve": var m = /^CVE-(\d+)-(\d+)$/.exec(o.cve); return m ? +m[1] * 1e7 + +m[2] : null;
      case "tier": return TIER_RANK[o.tier] || null;
      case "vendor": return ([o.vendor, o.product].filter(Boolean).join(" ") || "").toLowerCase() || null;
      case "cvss": return o.cvss == null ? null : +o.cvss;
      case "epss": var e = ep(o.cve); return e ? e.percentile : null;
      case "evidence": return (o.zeroDay ? 32 : 0) + (o.kev ? 16 : 0) + (o.itw ? 8 : 0) + ((o.poc || o.exploitRef) ? 4 : 0) + (o.attack ? 2 : 0) + (o.detection ? 1 : 0);
      case "published": return o.published || null;
    }
    return null;
  }
  function sortRows(list) {
    if (!sortKey) return list;
    if (!userSorted && F.indexOf("exploitedAt") >= 0) {
      var fresh = [], rest = [];
      list.forEach(function (r) { (isNew(row(r)) ? fresh : rest).push(r); });
      fresh.sort(function (a, b) { var x = row(a), y = row(b); return (y.exploitedAt || "").localeCompare(x.exploitedAt || "") || (y.published || "").localeCompare(x.published || ""); });
      return fresh.concat(sortPlain(rest));
    }
    return sortPlain(list);
  }
  function sortPlain(list) {
    var keyed = list.map(function (r, i) { return [sortVal(row(r), sortKey), i, r]; });
    keyed.sort(function (a, b) {
      if (a[0] == null || b[0] == null) return a[0] == null && b[0] == null ? a[1] - b[1] : a[0] == null ? 1 : -1;
      var c = typeof a[0] === "string" ? a[0].localeCompare(b[0]) : a[0] - b[0];
      return c ? c * sortDir : a[1] - b[1];
    });
    return keyed.map(function (k) { return k[2]; });
  }
  function initSort() {
    Array.prototype.forEach.call(document.querySelectorAll("#vv-results th[data-sort]"), function (th) {
      var label = th.textContent, b = el("button", { type: "button", cls: "sortbtn", text: label });
      th.textContent = ""; th.appendChild(b);
      b.addEventListener("click", function () {
        var k = th.getAttribute("data-sort");
        userSorted = true;
        if (sortKey === k) sortDir = -sortDir;
        else { sortKey = k; sortDir = (k === "cve" || k === "vendor") ? 1 : -1; }   // text A→Z first; numbers and dates high→low first
        page = 0; renderResults();
      });
    });
  }
  function markSort() {
    Array.prototype.forEach.call(document.querySelectorAll("#vv-results th[data-sort]"), function (th) {
      var on = th.getAttribute("data-sort") === sortKey;
      if (on) th.setAttribute("aria-sort", sortDir > 0 ? "ascending" : "descending"); else th.removeAttribute("aria-sort");
    });
  }
  function renderResults() {
    last = sortRows(filtered());
    markSort();
    var tb = $("vv-results").querySelector("tbody"); tb.textContent = "";
    var total = last.length, pages = Math.max(1, Math.ceil(total / PAGE));
    page = Math.min(page, pages - 1);
    $("vv-count").textContent = total + " CVE" + (total === 1 ? "" : "s") + " match" + (total === 1 ? "es" : "") +
      (total ? "." : ". Try a CVE ID, vendor or product, or clear the filters.");
    var nNew = userSorted ? 0 : last.filter(function (r) { return isNew(row(r)); }).length;
    if (nNew) $("vv-count").appendChild(el("span", null, [" " + nNew + " newly exploited in the last " + NEW_DAYS + " days " + (nNew === 1 ? "is" : "are") + " listed first; sort by a column to change the order."]));
    if (F.indexOf("tier") >= 0 && $("vf-tier").value) {
      var hidden = filtered(true).length - total;
      if (hidden > 0) {
        var sa = el("button", { type: "button", cls: "linkbtn", text: "show all screened CVEs" });
        sa.addEventListener("click", function () { $("vf-tier").value = ""; page = 0; renderResults(); });
        $("vv-count").appendChild(el("span", null, [" " + hidden.toLocaleString() + " more match outside the selected AEGIS rating: ", sa, "."]));
      }
    }
    var qtext = $("vv-q").value.trim();
    if (qtext.length > 2 && !/^CVE-/i.test(qtext)) {
      $("vv-count").appendChild(el("span", null, [" The catalog covers recent, exploited and vendor-advisory CVEs; for every CVE ever filed against “" + qtext.slice(0, 60) + "”, ",
        link("https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=" + encodeURIComponent(qtext.replace(/_/g, " ")), "search NVD"), "."]));
    }
    var qid = $("vv-q").value.trim().toUpperCase();
    if (CVE_RE.test(qid) && !last.some(function (r) { return r[0] === qid; }) && !filtered(true).some(function (r) { return r[0] === qid; })) {
      var la = el("a", { href: "?cve=" + qid, text: "Look up " + qid + " in the official CVE List" });
      la.addEventListener("click", function (ev) { ev.preventDefault(); go(qid, true); window.scrollTo(0, 0); });
      $("vv-count").appendChild(el("span", null, [" " + qid + " isn’t in the ThreatWatch catalog. ", la, "."]));
    }
    last.slice(page * PAGE, page * PAGE + PAGE).forEach(function (r) {
      var o = row(r), e = ep(o.cve);
      var a = el("a", { href: "?cve=" + o.cve, text: o.cve });
      a.addEventListener("click", function (ev) { ev.preventDefault(); go(o.cve, true); window.scrollTo(0, 0); });
      var cb = el("input", { type: "checkbox", "aria-label": "Add " + o.cve + " to test plan" });
      cb.checked = inPlan(o.cve); cb.disabled = !cb.checked && plan.length >= PLAN_MAX;
      cb.addEventListener("change", function () { togglePlan(o.cve); });
      tb.appendChild(el("tr", null, [
        el("td", null, [cb]),
        el("td", null, [a, window.TWInv ? window.TWInv.button(o.cve, { from: "validate", ref: o.cve, compact: true }) : null]),
        el("td", null, [tierChip(o.tier)]),
        el("td", null, [[o.vendor, o.product].filter(Boolean).join(" ") || "Unknown",
          o.aka ? el("span", { cls: "vv-aka", text: o.aka }) : null]),   // component named in the description, e.g. IIS
        el("td", { text: o.cvss != null ? o.cvss + " " + (o.severity || "") : "Not scored" }),
        el("td", { text: e ? pct(e.percentile) : "Unknown" }),
        el("td", null, [el("span", { cls: "chips" }, [
          isNew(o) ? el("span", { cls: "chip kev new", title: "First reported exploited " + o.exploitedAt, text: "New " + o.exploitedAt.slice(5) }) : null,
          o.zeroDay ? el("span", { cls: "chip zd", text: "Zero-day" }) : null,
          o.kev ? el("span", { cls: "chip kev", text: "KEV" }) : (o.itw ? el("span", { cls: "chip kev", text: "Exploited" }) : null),
          (o.poc || o.exploitRef) ? el("span", { cls: "chip exp", text: o.poc ? "PoC ×" + o.poc : "Exploit ref" }) : null,
          o.attack ? el("span", { cls: "chip att", text: "ATT&CK" }) : null,
          o.detection ? el("span", { cls: "chip det", text: "Detection" }) : null,
          o.fixRef || o.vendorAdv ? el("span", { cls: "chip fix", text: o.vendorAdv ? "Vendor fix" : "Fix ref" }) : null,
          o.vendorAdv === 2 ? el("span", { cls: "chip zd", text: "Awaiting CVE record" }) : null])]),
        el("td", { text: o.published || "Unknown" })
      ]));
    });
    var pg = $("vv-pager"); pg.textContent = "";
    if (pages > 1) {
      var prev = el("button", { type: "button", cls: "btn secondary", text: "← Previous" });
      var next = el("button", { type: "button", cls: "btn secondary", text: "Next →" });
      prev.disabled = page === 0; next.disabled = page >= pages - 1;
      prev.addEventListener("click", function () { page--; renderResults(); });
      next.addEventListener("click", function () { page++; renderResults(); });
      pg.appendChild(prev); pg.appendChild(el("span", { cls: "muted", text: "Page " + (page + 1) + " of " + pages })); pg.appendChild(next);
    }
  }

  // ------------------------------------------------------------------ detail
  function showDetail(cve) {
    var d = $("vv-detail"); d.textContent = "";
    var back = el("a", { href: location.pathname, cls: "vv-back", text: "← Back to CVE search" });
    back.addEventListener("click", function (ev) { ev.preventDefault(); go("", true); });
    d.appendChild(back);
    if (!CVE_RE.test(cve)) {
      d.appendChild(el("p", { cls: "notice", text: "“" + cve.slice(0, 40) + "” isn’t a valid CVE ID. Use the format CVE-YYYY-NNNN." }));
      return;
    }
    document.title = cve + " — Vulnerability Validation | Aegis ThreatWatch";
    if (!idx) {
      d.appendChild(el("h2", { text: cve }));
      d.appendChild(el("p", { cls: "notice", text: "The CVE catalog hasn’t been built yet, so no CVE can be looked up here at the moment. It is generated automatically after the next published daily brief." }));
      d.appendChild(el("p", null, ["Meanwhile, see the official record on ", link("https://nvd.nist.gov/vuln/detail/" + cve, "NVD"),
        " or ", link("https://www.cve.org/CVERecord?id=" + cve, "CVE.org"), ", or today’s ", el("a", { href: "./", text: "daily brief" }), "."]));
      return;
    }
    var inIndex = idx.items.some(function (r) { return r[0] === cve; });
    if (!inIndex) { notFound(d, cve); return; }
    d.appendChild(el("p", { cls: "muted", text: "Loading " + cve + "…" }));
    getJSON("data/cves/" + cve.split("-")[1] + "/" + cve + ".json").then(function (r) {
      d.removeChild(d.lastChild); renderRecord(d, r);
    }).catch(function () { d.removeChild(d.lastChild); notFound(d, cve); });
  }

  // CVEs outside the catalog: fetch the official CVE List record live (assets/tw-cvelist.js)
  var cveIdxP = null;
  function notFound(d, cve) {
    if (!window.TWCveList) { notFoundPlain(d, cve); return; }
    var wait = el("p", { cls: "muted", text: "Not in the ThreatWatch catalog — fetching " + cve + " from the official CVE List…" });
    d.appendChild(wait);
    cveIdxP = cveIdxP || getJSON("data/cve-index.json").catch(function () { return { cves: {} }; });
    Promise.all([window.TWCveList.lookup(cve), cveIdxP]).then(function (res) {
      d.removeChild(wait);
      if (!res[0]) {
        d.appendChild(el("h2", { text: cve }));
        d.appendChild(el("p", { cls: "notice", text: cve + " isn’t in the official CVE List. It may not exist, or may not be published yet. Check the ID." }));
        return;
      }
      renderLive(d, res[0], ((res[1] || {}).cves || {})[cve] || []);
    }).catch(function () { d.removeChild(wait); notFoundPlain(d, cve); });
  }

  function renderLive(d, r, groups) {
    var cv = r.cvss, e = ep(r.cve), A = window.TWAssess;
    d.appendChild(el("div", { cls: "vv-head" }, [el("h2", { text: r.cve }),
      el("span", { cls: "meta", text: [r.vendor, r.product].filter(Boolean).join(" ") || "Product not stated" }),
      window.TWInv ? window.TWInv.button(r.cve, { from: "validate", ref: r.cve }) : null]));
    // the CVE List record in the catalog's shape, so the summary and the assessment work the same way
    var shaped = { cve: r.cve, source: "CVE List", vendor: r.vendor, product: r.product, title: r.title, description: r.description, published: r.published,
      cvss: cv ? { score: cv.score, severity: cv.severity, vector: cv.vector, version: cv.version } : null, kev: r.kev, cwes: r.cwes || [],
      affected: r.affected || [], references: r.references || [], vendorRefs: [], fixRefs: [], detections: [] };
    var notices = ["Not in the ThreatWatch catalog: this record was fetched live from the official CVE List (CVE Program, with CISA’s added scores). Exploit, detection, vendor-advisory and test-plan data are only held for catalog CVEs, so the assessment below rests on the CVE record and KEV alone."];
    if (r.state === "REJECTED") notices.unshift("This CVE ID was REJECTED by the CVE Program and does not describe a valid vulnerability.");
    var bf = A.brief(shaped, { epss: e });
    var actions = r.state === "REJECTED" ? [] : [" ", el("a", { href: "map.html?q=" + encodeURIComponent(r.cve), text: "See " + r.cve + " on the Threat Map" })];
    var sum = summaryCard(shaped, bf, { live: true, notices: notices, assessRecord: shaped, actions: actions });
    if (r.state === "REJECTED") { var ob = sum.querySelector(".vv-open"); if (ob) ob.parentNode.removeChild(ob); }
    d.appendChild(el("div", { cls: "vv-triage", id: "vv-triage" }, [sum, el("div", { id: "assess-out", cls: "vv-assess-slot" })]));

    d.appendChild(el("h3", { cls: "vv-ev-h", text: "Supporting evidence" }));
    var expl = r.ssvc && r.ssvc.Exploitation;
    var badges = [
      ["kev", !!r.kev, "KEV-listed", r.kev ? "Added " + (r.kev.dateAdded || "date unknown") : "Not in CISA KEV"],
      ["itw", expl === "active", "CISA: exploitation", expl ? "CISA SSVC: " + expl + (r.ssvc.Automatable ? " · automatable: " + r.ssvc.Automatable : "") : "No CISA assessment"],
      ["crit", !!(cv && cv.score >= 9), "Critical CVSS", cv ? "CVSS " + cv.version + " " + cv.score + " " + (cv.severity || "") + " · scored by " + cv.by : "Not scored"],
      ["epss", !!(e && e.percentile >= 0.95), "High EPSS", e ? (e.score * 100).toFixed(1) + "% · " + pct(e.percentile) + " pct" : "EPSS not held for this CVE"],
      ["exp", groups.length > 0, "Threat actor use (ATT&CK)", groups.length ? groups.map(function (g) { return g.name; }).filter(function (v, i, a) { return a.indexOf(v) === i; }).slice(0, 6).join(", ") : "None recorded in MITRE ATT&CK"]
    ];
    var g = [el("div", { cls: "badges", role: "list", "aria-label": "Risk indicators" }, badges.map(function (b) {
      return el("div", { cls: "rbadge " + b[0] + (b[1] ? " on" : " off"), role: "listitem" },
        [el("b", { text: b[2] + (b[1] ? "" : ": no") }), el("span", { text: b[3] })]);
    }))];
    if (r.description) g.push(el("p", { text: r.description }));
    var facts = [
      ["Published", r.published || "Unknown"], ["Last updated", r.updated || "Unknown"], ["Assigned by", r.assigner || "Unknown"],
      ["Weakness (CWE)", null], ["Affected", r.affected.length ? r.affected.join("; ") : "Not stated in the record"]
    ];
    var dl = el("dl", { cls: "facts" });
    facts.forEach(function (f) {
      var dd = el("dd");
      if (f[0] === "Weakness (CWE)") {
        if (!r.cwes.length) dd.textContent = "Not stated";
        r.cwes.forEach(function (c, i) {
          var num = /^CWE-(\d+)$/.exec(c);
          if (i) dd.appendChild(document.createTextNode(", "));
          dd.appendChild(num ? link("https://cwe.mitre.org/data/definitions/" + num[1] + ".html", c) : document.createTextNode(c));
        });
      } else dd.textContent = f[1];
      dl.appendChild(el("dt", { text: f[0] })); dl.appendChild(dd);
    });
    g.push(dl);
    d.appendChild(group("threat-evidence", "CVE record and threat evidence", expl ? "CISA SSVC: " + expl : "from the CVE List", g));
    var refs = [];
    if (r.references.length) refs.push(el("ul", null, r.references.map(function (x) { return el("li", null, [link(x.url, x.name)]); })));
    refs.push(el("p", null, [link(r.recordUrl, "CVE.org record"), " · ", link("https://nvd.nist.gov/vuln/detail/" + r.cve, "NVD")]));
    d.appendChild(group("sources-refs", "Sources and references", r.references.length + " references", refs));
  }

  function notFoundPlain(d, cve) {
    d.appendChild(el("h2", { text: cve }));
    d.appendChild(el("p", { cls: "notice", text: "This CVE isn’t in the ThreatWatch catalog. " + ((status && status.coverage) || "") }));
    d.appendChild(el("p", null, ["Check the official record on ", link("https://nvd.nist.gov/vuln/detail/" + cve, "NVD"),
      " or ", link("https://www.cve.org/CVERecord?id=" + cve, "CVE.org"), ". No EPSS, KEV or detection data is shown because none is held here — that is not the same as zero risk."]));
  }

  var FIXLABEL = { vendor_fix: "Fix", mitigation: "Mitigation", workaround: "Workaround", none_available: "No fix yet", no_fix_planned: "No fix planned" };
  function advFixes(advs) { return advs.reduce(function (n, a) { return n + (a.fixes || []).filter(function (f) { return f.type === "vendor_fix" || f.type === "mitigation" || f.type === "workaround"; }).length; }, 0); }
  function renderAdvisories(d, advs) {
    d.appendChild(el("h3", { text: "Vendor advisories (" + advs.length + ")" }));
    advs.forEach(function (a) {
      var box = el("div", { cls: "vv-adv" });
      box.appendChild(el("p", null, [el("strong", { text: (a.vendor || a.publisher || "Vendor") + " · " }), a.url ? link(a.url, (a.id ? a.id + ": " : "") + (a.title || "advisory")) : (a.title || a.id || "advisory")]));
      var meta = [a.source === "CSAF" ? "CSAF advisory" : a.source === "GitHub" ? "GitHub Security Advisory" : "Vendor advisory feed",
        a.released ? "released " + a.released.slice(0, 10) : null, a.updated && a.updated !== a.released ? "updated " + a.updated.slice(0, 10) : null,
        a.cvss != null ? "vendor CVSS " + a.cvss + (a.severity ? " " + a.severity : "") : a.severity ? "severity " + a.severity : null];
      box.appendChild(el("p", { cls: "muted", text: meta.filter(Boolean).join(" · ") }));
      if (a.exploited === true) box.appendChild(el("p", { cls: "notice", text: "The vendor reports this vulnerability as exploited." + (a.exploitNote ? " (" + a.exploitNote + ")" : "") }));
      else if (a.exploitNote) box.appendChild(el("p", { cls: "muted", text: "Vendor exploitation statement: " + a.exploitNote }));
      if (a.products && a.products.length) box.appendChild(el("p", null, ["Affected: " + a.products.join("; ") + (a.productsMore ? " and " + a.productsMore + " more" : "")]));
      if (a.fixes && a.fixes.length) box.appendChild(el("ul", null, a.fixes.map(function (f) {
        return el("li", null, [el("strong", { text: (FIXLABEL[f.type] || f.type) + ": " }), f.text || "", f.url ? " " : null, f.url ? link(f.url, "details") : null]);
      })));
      if (a.csaf) box.appendChild(el("p", { cls: "muted" }, ["Machine-readable: ", link(a.csaf, "CSAF document")]));
      d.appendChild(box);
    });
  }

  // ---- expanded CVE record: identify → what is affected → why it matters → assessment action → evidence (collapsed)
  function shortName(r) {
    var p = [r.vendor, (r.product || "").replace(/\s*\(\+\d+ other products?\)$/, "")].filter(Boolean).join(" ");
    return r.aka ? (p ? p + " — " + r.aka : r.aka) : r.title || (p ? p + " vulnerability" : "Product not yet identified");
  }
  function summaryCard(r, bf, opts) {
    var sum = el("section", { cls: "card vv-summary", "aria-labelledby": "vv-sum-h" });
    var sg = r.significance;
    sum.appendChild(el("p", { cls: "vv-label", text: (opts.live ? "CVE List record · " : "Significant Vulnerability · ") + r.cve }));
    sum.appendChild(el("h3", { id: "vv-sum-h", text: shortName(r) }));
    sum.appendChild(el("p", { cls: "vv-signals" }, [el("span", { cls: "vv-signal " + bf.signal.kind, text: bf.signal.text }),
      sg && sg.tier && bf.signal.kind !== "rating" ? " " : null, sg && sg.tier && bf.signal.kind !== "rating" ? tierChip(sg.tier) : null]));
    (opts.notices || []).forEach(function (t) { sum.appendChild(el("p", { cls: "notice vv-limit", text: t })); });
    var a = bf.affected;
    sum.appendChild(el("h4", { text: "What is affected?" }));
    if (!a.lines.length) sum.appendChild(el("p", { text: (a.product ? a.product + ". " : "") + "Affected versions are not published in the data AEGIS holds." }));
    else if (a.lines.length === 1) sum.appendChild(el("p", { text: a.lines[0] + (a.versionSource ? " (" + a.versionSource + ")" : "") }));
    else {
      sum.appendChild(el("ul", { cls: "plain vv-aff" }, a.lines.map(function (l) { return el("li", { text: l }); })));
      if (a.versionSource) sum.appendChild(el("p", { cls: "muted", text: "Source: " + a.versionSource + "." }));
    }
    if (a.fixKnown) sum.appendChild(el("p", null, [el("strong", { text: "Fixed release (" + a.fixSource + "): " }),
      a.fixed.map(function (f) { return f.product + ": " + f.text; }).join("; ")]));
    if (a.advisory) sum.appendChild(el("p", null, [el("strong", { text: "Primary advisory: " }), link(a.advisory.url, a.advisory.label)]));
    if (a.notes.length) sum.appendChild(el("p", { cls: "muted vv-limit", text: a.notes.join(" ") }));
    if (!a.advisory) sum.appendChild(el("p", { cls: "muted" }, ["Next step: check the vendor’s security advisories, and the ", link("https://nvd.nist.gov/vuln/detail/" + r.cve, "NVD record"), "."]));
    sum.appendChild(el("h4", { text: "Why it matters" }));
    sum.appendChild(el("p", null, [bf.why.lead + " ", el("span", { cls: "vv-ev " + bf.why.evidence.kind, text: bf.why.evidence.text })]));
    var asb = el("button", { type: "button", cls: "btn vv-open", id: "assess-btn", "aria-controls": "assess-out", text: "Open vulnerability assessment →" });
    asb.addEventListener("click", function () { renderAssessment(opts.assessRecord || r, asb); });
    sum.appendChild(el("p", { cls: "vv-actions" }, [asb].concat(opts.actions || [])));
    return sum;
  }
  function group(id, title, note, kids) {
    var g = el("details", { cls: "vv-group", id: id }, [el("summary", null, [el("span", { text: title }), note ? el("span", { cls: "muted", text: " · " + note }) : null])]);
    kids.forEach(function (k) { if (k) g.appendChild(k); });
    return g;
  }
  // open any collapsed group that holds the #target (deep links such as #playbook and #pb-step-2 from the threat hunt)
  function openHash() {
    var id = (location.hash || "").slice(1), t = id && document.getElementById(id);
    if (!t) return;
    for (var n = t; n; n = n.parentElement) if (n.tagName === "DETAILS") n.open = true;
    t.scrollIntoView({ block: "start" });
  }
  window.addEventListener("hashchange", openHash);

  function renderRecord(d, r) {
    var e = ep(r.cve), cv = r.cvss, A = window.TWAssess;
    var bf = A.brief(r, { epss: e, playbook: ctx.playbooks[r.cve] || null });
    d.appendChild(el("div", { cls: "vv-head" }, [el("h2", { text: r.cve }),
      el("span", { cls: "meta", text: [r.vendor, r.product].filter(Boolean).join(" ") || "Product unknown" }),
      window.TWInv ? window.TWInv.button(r.cve, { from: "validate", ref: r.cve }) : null]));
    var advs = r.vendorAdvisories || [], notices = [];
    if (r.vendorPublishedOnly) notices.push("Vendor-published, awaiting CVE record: " + (advs[0] && advs[0].vendor ? advs[0].vendor : "the vendor") +
      " has released an advisory, but NVD and the official CVE List don’t have a record yet. Details come from the vendor advisory until NVD data is published.");
    else if (r.cveListOnly) notices.push("Published in the official CVE List; NVD hasn’t analysed it yet. Details come from the CVE record and any vendor advisories.");
    else if (r.nvdPending) notices.push("NVD details haven’t been collected yet, so CVSS and affected versions may be missing until the next catalog run.");
    var pb = el("button", { type: "button", cls: "btn secondary", id: "plan-toggle" });
    function pbText() { pb.textContent = inPlan(r.cve) ? "✓ In test plan — remove" : "Add to controlled test plan"; pb.disabled = !inPlan(r.cve) && plan.length >= PLAN_MAX; }
    pb.addEventListener("click", function () { togglePlan(r.cve); pbText(); });
    pbText();
    d.appendChild(el("div", { cls: "vv-triage", id: "vv-triage" }, [
      summaryCard(r, bf, { notices: notices, actions: [" ", pb, " ", el("a", { href: "#plan", text: "View plan" })] }),
      el("div", { id: "assess-out", cls: "vv-assess-slot" })]));

    // supporting evidence, grouped and collapsed below the main action
    d.appendChild(el("h3", { cls: "vv-ev-h", text: "Supporting evidence and deeper work" }));
    var pbLink = el("a", { href: "#playbook", text: "Validation playbook" });
    var hunt = huntLink(r.cve);
    d.appendChild(el("p", { cls: "vv-deeper" }, ["Go deeper: ", pbLink, hunt ? " · " : null, hunt ? el("a", { href: hunt, text: "Hunt for exploitation in the Investigation Center" }) : null,
      " · ", el("a", { href: "#plan", text: "Controlled test plan" }), " · ", el("a", { href: "#multi", text: "Assess several CVEs" })]));

    // group 1: affected products and vendor advisories
    var g1 = [];
    if (r.title || r.description) g1.push(el("section", { cls: "card" }, [el("h3", { text: "Description" }), r.title ? el("p", { cls: "lead", text: r.title }) : null, r.description ? el("p", { text: r.description }) : null]));
    var aff = el("section", { cls: "card" }, [el("h3", { text: "Affected products (NVD CPE configuration)" })]);
    if (!r.affected.length) aff.appendChild(el("p", { cls: "muted", text: "Unknown — NVD hasn’t published affected configurations. Use the vendor advisory." }));
    else {
      aff.appendChild(el("div", { cls: "tbl-wrap" }, [el("table", null, [
        el("thead", null, [el("tr", null, ["Vendor", "Product", "Vulnerable versions"].map(function (h) { return el("th", { scope: "col", text: h }); }))]),
        el("tbody", null, r.affected.map(function (a) { return el("tr", null, [el("td", { text: a.vendor }), el("td", { text: a.product }), el("td", { cls: "mono", text: a.versions })]); }))])]));
      if (r.affectedTruncated) aff.appendChild(el("p", { cls: "muted", text: "More configurations exist; see NVD." }));
      aff.appendChild(el("p", { cls: "muted", text: "“< X” means versions before X are listed as vulnerable. Confirm the fixed version in the vendor advisory — backports can differ." }));
    }
    g1.push(aff);
    var advBox = el("div");
    if (advs.length) renderAdvisories(advBox, advs);
    g1.push(advBox);
    d.appendChild(group("affected-details", "Affected products and vendor advisories",
      (r.affected.length ? r.affected.length + (r.affectedTruncated ? "+" : "") + " NVD entries" : "no NVD entries") + " · " + advs.length + " advisor" + (advs.length === 1 ? "y" : "ies"), g1));

    // group 2: threat evidence
    var g2 = [];
    var sg = r.significance;
    if (sg) {
      var why = sg.decidedBy === "weights" ? "weighted score across the seven significance dimensions" : floorText(sg.decidedBy) + " (rule " + sg.decidedBy + ")";
      var SIGN = { kev: "KEV", itw: "Exploited", poc: "Public PoC", likely: "Likely to be exploited" };
      g2.push(el("p", { cls: "vv-sig" }, [el("b", { text: "AEGIS rating: " }), tierChip(sg.tier),
        " " + (sg.tracked ? "Tracked" : "Not tracked") + " · " + why + ".",
        (sg.trackingSignals || []).length ? el("span", { cls: "muted", text: " Always tracked because: " + sg.trackingSignals.map(function (k) { return SIGN[k] || k; }).join(", ") + "." }) : null]));
    }
    var exploit = r.exploitStatus || {}, xp = r.exploitation || {}, pocs = r.pocs || {}, intel = r.intel || {};
    var others = (xp.sources || []).filter(function (s) { return s.source !== "CISA KEV"; });
    var badges = [
      ["zd", !!xp.zeroDay, "Zero-day (in the wild)", xp.zeroDay ? "Tracked by Google Project Zero" + (r.zeroDay && r.zeroDay.discovered ? " · discovered " + r.zeroDay.discovered : "") : "Not in Project Zero’s tracker"],
      ["kev", !!r.kev, "KEV-listed", r.kev ? "Added " + r.kev.dateAdded + (r.kev.ransomware === "known" ? " · ransomware use known" : "") : "Not in CISA KEV"],
      ["epss", !!(e && e.percentile >= 0.95), "High EPSS", e ? (e.score * 100).toFixed(1) + "% · " + pct(e.percentile) + " pct · " + (epss.date || "date unknown") : "EPSS unknown"],
      ["crit", !!(cv && cv.score >= 9), "Critical CVSS", cv ? (cv.version ? "CVSS " + cv.version : "CVSS") + " " + cv.score + " " + (cv.severity || "") + (cv.source && /advisory/.test(cv.source) ? " · from " + cv.source : "") : "Not scored"],
      ["itw", others.length > 0, "Other exploitation reports", others.length ? others.map(function (s) { return s.source; }).join(", ") : "None beyond KEV"],
      ["exp", !!exploit.publicExploitReference, "Public exploit / PoC", exploit.publicExploitReference ? pocSummary(pocs) : "None found in Metasploit, Exploit-DB, GitHub or NVD"],
      ["prec", false, "Used in past attacks", "Checking the AEGIS incident history…"],
      ["fix", r.fixRefs.length > 0 || advFixes(advs) > 0, "Vendor fix / mitigation",
        r.fixRefs.length || advFixes(advs) ? [r.fixRefs.length ? r.fixRefs.length + " NVD patch/mitigation reference(s)" : null,
          advFixes(advs) ? advFixes(advs) + " fix(es) in vendor advisories" : null].filter(Boolean).join(" · ") : "None referenced in NVD or vendor advisories"]
    ];
    g2.push(el("div", { cls: "badges", role: "list", "aria-label": "Risk indicators" }, badges.map(function (b) {
      return el("div", { cls: "rbadge " + b[0] + (b[1] ? " on" : " off"), role: "listitem" },
        [el("b", { text: b[2] + (b[1] ? "" : ": no") }), el("span", { text: b[3] })]);
    })));
    g2.push(el("p", { cls: "muted", text: "High EPSS = 95th percentile or above. These indicators are separate kinds of evidence — none on its own means a specific system is vulnerable or compromised." }));
    // attack precedent: has this CVE, or its type of vulnerability, been used in recorded attacks? (tw-precedent.js)
    var precSlot = el("div", { id: "prec-slot" });
    g2.push(precSlot);
    // evidence ribbon
    var usable = r.detections.filter(function (x) { return x.reviewStatus !== "rejected"; });
    var reviewed = usable.filter(function (x) { return x.reviewStatus === "reviewed"; });
    g2.push(el("section", { cls: "card", "aria-labelledby": "rib-h" }, [
      el("h3", { id: "rib-h", text: "Evidence path" }),
      el("ol", { cls: "ribbon" }, [
        el("li", { cls: "met" }, [el("span", { cls: "st", text: "Advisory" }), el("strong", { text: "Published" }),
          el("p", { text: r.vendorPublishedOnly ? "Vendor advisory released " + (r.published || "").slice(0, 10) + "; no NVD record yet." :
            r.published ? "NVD published " + r.published.slice(0, 10) + "." : (r.kev ? "Listed by CISA KEV." : "Advisory date unknown.") })]),
        el("li", null, [el("span", { cls: "st", text: "Possible exposure" }), el("strong", { text: "Check your inventory" }),
          el("p", { text: r.affected.length ? "Exposed only if you run an affected product and version (see Affected)." :
            advs.some(function (a) { return a.products && a.products.length; }) ? "Check the affected products listed in the vendor advisory." :
            "Affected versions not yet published by NVD; use the vendor advisory." })]),
        el("li", { cls: usable.length ? "" : "na" }, [el("span", { cls: "st", text: "Detection signal" }),
          el("strong", { text: usable.length ? usable.length + " public check" + (usable.length > 1 ? "s" : "") : "No public check indexed" }),
          el("p", { text: usable.length ? (reviewed.length ? reviewed.length + " reviewed by Aegis. " : "Not yet reviewed by Aegis. ") + "A positive result is a signal for analyst review, not a confirmed finding." : "Rely on version and configuration checks." })]),
        el("li", { cls: "na" }, [el("span", { cls: "st", text: "Analyst-confirmed" }), el("strong", { text: "Requires authorized testing" }),
          el("p", { text: "Only after authorized testing and human review. Never inferred from public data." })])
      ])
    ]));
    // exploitation intelligence
    var xli = (xp.sources || []).map(function (s) {
      return el("li", null, [link(s.url, s.source), s.date ? " · " + s.date : ""]);
    });
    if (!xli.length) xli.push(el("li", { text: "No exploitation reported by CISA KEV, Project Zero, ENISA EUVD or VulnCheck." }));
    var zcard = [el("h3", { text: "Exploitation & zero-day intelligence" }), el("ul", { cls: "plain" }, xli)];
    var z = r.zeroDay;
    if (z) {
      var zdl = el("dl", { cls: "facts" });
      [["Type", z.type], ["Discovered in the wild", z.discovered], ["Patched", z.patched], ["Reported by", z.reportedBy]].forEach(function (f) {
        zdl.appendChild(el("dt", { text: f[0] })); zdl.appendChild(el("dd", { text: unknown(f[1]) }));
      });
      zcard.push(el("p", { cls: "muted", text: "Google Project Zero tracks this as a zero-day exploited before a fix was available." }), zdl);
      var zl = [["Vendor advisory", z.advisoryUrl], ["Technical analysis", z.analysisUrl], ["Root cause analysis", z.rcaUrl]]
        .filter(function (x) { return safeHref(x[1]); }).map(function (x) { return el("li", null, [link(x[1], x[0])]); });
      if (zl.length) zcard.push(el("ul", { cls: "plain" }, zl));
    }
    if (intel.ransomware === "known") zcard.push(el("p", { cls: "notice", text: "Known use in ransomware campaigns." }));
    if ((intel.exploitationReports || []).length) zcard.push(el("p", null, ["Exploitation reports (VulnCheck): "].concat(
      intel.exploitationReports.slice(0, 6).map(function (x, i) { return el("span", null, [i ? ", " : "", link(x.url, x.added || "report " + (i + 1))]); }))));
    zcard.push(el("p", { cls: "muted", text: "Compromise of a specific system can’t be determined from public data. " + (exploit.note || "") }));
    var left = el("div"), right = el("div");
    left.appendChild(el("section", { cls: "card" }, zcard));
    // public exploits & PoCs
    var pc = [el("h3", { text: "Public exploits & proof-of-concept code" })];
    function pgroup(title, items, fn) { if (items && items.length) pc.push(el("h4", { text: title }), el("ul", { cls: "plain" }, items.map(fn))); }
    pgroup("Metasploit modules", pocs.metasploit, function (m) {
      return el("li", null, [link(m.url, m.module || m.name), " · " + [m.type, m.rank && m.rank + " rank", m.check ? "has check()" : null].filter(Boolean).join(" · ")]);
    });
    pgroup("Exploit-DB", pocs.exploitdb, function (x) {
      return el("li", null, [link(x.url, "EDB-" + x.id), " · " + [x.title, x.type, x.verified ? "verified" : "unverified", x.published].filter(Boolean).join(" · ")]);
    });
    pgroup("VulnCheck XDB", pocs.vulncheckXdb, function (x) { return el("li", null, [link(x.url, x.type || "exploit"), x.added ? " · " + x.added : ""]); });
    pgroup("GitHub PoCs (top " + (pocs.github || []).length + " of " + (pocs.githubTotal || 0) + " by stars)", pocs.github, function (g) {
      return el("li", null, [link(g.url, g.repo), " · ★" + g.stars + (g.updated ? " · updated " + g.updated : "") + (g.description ? " — " + g.description : "")]);
    });
    pgroup("References tagged Exploit by NVD", pocs.nvdTagged || r.exploitRefs, function (u) { return el("li", null, [link(u)]); });
    if (pc.length === 1) pc.push(el("p", { cls: "muted", text: "No public exploit or PoC found in Metasploit, Exploit-DB, GitHub (PoC-in-GitHub) or NVD references." }));
    else pc.push(el("p", { cls: "notice", text: "Links only — nothing is downloaded or run. GitHub PoCs are unvetted and sometimes contain malware: review code in an isolated lab, never on production, and only against systems you are authorized to test." }));
    left.appendChild(el("section", { cls: "card" }, pc));
    // MITRE ATT&CK and threat actors
    var tech = (r.attack && r.attack.techniques) || [];
    var ac = [el("h3", { text: "Threat actors & MITRE ATT&CK" })];
    function agroup(title, items) { if (items && items.length) ac.push(el("h4", { text: title }), el("ul", { cls: "plain" }, items.map(function (x) { return el("li", null, [link(x.url, x.id + " " + (x.name || ""))]); }))); }
    agroup("Groups", intel.groups); agroup("Campaigns", intel.campaigns); agroup("Software", intel.software);
    if (tech.length) ac.push(el("h4", { text: "Techniques" }), el("ul", { cls: "plain" }, tech.map(function (t) {
      var kind = { exploitation_technique: "how it’s exploited", primary_impact: "primary impact", secondary_impact: "secondary impact" }[t.mappingType];
      return el("li", null, [link(t.url, t.id + " " + (t.name || "")), " · " + [kind, t.via].filter(Boolean).join(" · ")]);
    })));
    var cm = tech.filter(function (t) { return t.comment; })[0];
    if (cm) ac.push(el("p", { cls: "muted", text: "CTID note: " + cm.comment }));
    if (ac.length === 1) ac.push(el("p", { cls: "muted", text: "No ATT&CK group, campaign or technique cites this CVE yet." }));
    else ac.push(el("p", { cls: "muted", text: "Groups, campaigns and software are listed only where MITRE ATT&CK’s own text cites this CVE. Technique mappings come from ATT&CK procedure examples and the Center for Threat-Informed Defense KEV mappings." }));
    right.appendChild(el("section", { cls: "card" }, ac));
    // patch-window rubric (docs/THREATWATCH.md): network position and asset criticality, separate from the exposure status
    var expSel = el("select", { id: "pc-exp" }, [["unknown", "Unknown"], ["internet", "Internet-facing"], ["internal", "Internal only"], ["none", "Not deployed"]]
      .map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    var critSel = el("select", { id: "pc-crit" }, [["unknown", "Unknown"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]]
      .map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    var out = el("div", { "aria-live": "polite" });
    right.appendChild(el("section", { cls: "card", "aria-labelledby": "pc-h" }, [
      el("h3", { id: "pc-h", text: "Patch-window rubric" }),
      el("p", { cls: "muted", text: "Optional. Estimates a response window from network position and asset criticality. Nothing you choose here leaves your browser." }),
      el("div", { cls: "calc" }, [el("label", null, ["Network position", expSel]), el("label", null, ["Asset criticality", critSel])]),
      out,
      el("p", { cls: "muted", text: "Guidance only, not policy. Response windows are suggestions." })
    ]));
    function calc() { out.textContent = ""; var p = priority(r, e, expSel.value, critSel.value);
      out.appendChild(el("div", { cls: "tier", text: p.tier })); out.appendChild(el("p", { text: p.window }));
      out.appendChild(el("ul", { cls: "plain" }, p.reasons.map(function (t) { return el("li", { text: t }); }))); }
    expSel.addEventListener("change", calc); critSel.addEventListener("change", calc); calc();
    g2.push(el("div", { cls: "vv-grid" }, [left, right]));
    var evNote = [r.kev ? "CISA KEV" : null, xp.zeroDay ? "zero-day" : null, others.length ? "exploitation reports" : null, exploit.publicExploitReference ? "public PoC" : null, (intel.groups || []).length ? "threat actors" : null].filter(Boolean);
    d.appendChild(group("threat-evidence", "Threat evidence", evNote.length ? evNote.join(", ") : "no exploitation or PoC recorded", g2));
    if (window.TWPrecedent) window.TWPrecedent.load().then(function (data) {
      var badge = d.querySelector(".rbadge.prec");
      if (!data.ok) { if (badge) badge.querySelector("span").textContent = "Incident history not available"; return; }
      var a = window.TWPrecedent.assess(r.cve, { vendor: r.vendor, product: r.product, cwes: r.cwes, kev: r.kev }, data);
      if (badge) {
        var on = a.level !== "none";
        badge.className = "rbadge prec " + (on ? "on " + a.level : "off");
        badge.querySelector("b").textContent = a.level === "used" ? "Used in past attacks" : a.level === "type" ? "Type used in past attacks" : "Used in past attacks: no";
        var h = a.history;
        badge.querySelector("span").textContent = a.level === "used" ? ((h && h.incidents) ? h.incidents + " recorded incident" + (h.incidents > 1 ? "s" : "") : "CISA KEV: exploited in the wild")
          : a.level === "type" ? (a.weakness.cwe + ": " + a.weakness.exploitedCves + " exploited CVEs") : "No recorded precedent";
      }
      precSlot.appendChild(window.TWPrecedent.render(a, { asOf: (epss.date || ""), onCve: function (c) { go(c, true); window.scrollTo(0, 0); } }));
    });

    // group 3: sources and references
    var g3 = [];
    var facts = [
      ["CVSS", cv ? cv.score + " " + (cv.severity || "") + " (v" + cv.version + ", source " + unknown(cv.source) + ")" : "Unknown"],
      ["Vector", cv ? unknown(cv.vector) : "Unknown"],
      ["Attack / auth / UI", cv ? [unknown(cv.attackVector), "privileges " + unknown(cv.privileges), "user interaction " + unknown(cv.userInteraction)].join(" · ") : "Unknown"],
      ["EPSS", e ? (e.score * 100).toFixed(2) + "% probability · " + pct(e.percentile) + " percentile · model date " + (epss.date || "unknown") : "Unknown (no EPSS score published)"],
      ["CISA KEV", r.kev ? "Listed " + r.kev.dateAdded + " · federal due date " + unknown(r.kev.dueDate) + " · ransomware use " + r.kev.ransomware : "Not listed"],
      ["Required action (KEV)", r.kev ? unknown(r.kev.requiredAction) : "—"],
      ["Weakness", r.cwes.length ? r.cwes.join(", ") : "Unknown"],
      ["NVD status", unknown(r.nvdStatus) + (r.lastModified ? " · modified " + r.lastModified.slice(0, 10) : "")]
    ];
    var dl = el("dl", { cls: "facts" });
    facts.forEach(function (f) { dl.appendChild(el("dt", { text: f[0] })); dl.appendChild(el("dd", { text: f[1] })); });
    var l3 = el("div"), r3 = el("div");
    l3.appendChild(el("section", { cls: "card" }, [el("h3", { text: "Key facts" }), dl]));
    var refs = [{ label: "NVD", url: "https://nvd.nist.gov/vuln/detail/" + r.cve }];
    if (r.kev) refs.push({ label: "CISA KEV", url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" });
    r.vendorRefs.concat(r.fixRefs).forEach(function (x) { if (!refs.some(function (y) { return y.url === x.url; })) refs.push({ label: x.tags.join(", ") || "Reference", url: x.url }); });
    r.references.forEach(function (x) { if (refs.length < 14 && !refs.some(function (y) { return y.url === x.url; })) refs.push({ label: x.tags.join(", ") || "Reference", url: x.url }); });
    r3.appendChild(el("section", { cls: "card" }, [el("h3", { text: "Primary references" }),
      el("ul", { cls: "plain refs" }, refs.map(function (x) {
        var b = el("button", { type: "button", cls: "btn secondary copy", text: "Copy", "aria-label": "Copy link: " + x.label });
        b.addEventListener("click", function () { copy(x.url, b); });
        return el("li", null, [el("span", { cls: "muted", text: x.label + ": " }), link(x.url), b]);
      }))]));
    var ap = r.appearsIn || {}, rel = [];
    (ap.briefs || []).slice(-5).reverse().forEach(function (b) {
      var isLatest = b === (status && status.latestEdition);
      rel.push(el("li", null, [isLatest ? el("a", { href: "./", text: "Daily brief " + b + " (today’s edition)" }) : "Daily brief " + b]));
    });
    (ap.months || []).forEach(function (m) { rel.push(el("li", null, [el("a", { href: "./#monthly", text: "Monthly summary " + m })])); });
    l3.appendChild(el("section", { cls: "card" }, [el("h3", { text: "In ThreatWatch" }),
      rel.length ? el("ul", { cls: "plain" }, rel) : el("p", { cls: "muted", text: "Not yet featured in a daily brief or monthly summary." })]));
    var pv = r.provenance || {};
    l3.appendChild(el("section", { cls: "card" }, [el("h3", { text: "Sources & freshness" }), el("ul", { cls: "plain" }, [
      pv.nvd ? el("li", null, [link(pv.nvd.url, "NVD"), " · record modified " + unknown(pv.nvd.lastModified).slice(0, 10)]) : el("li", { text: "NVD: not yet collected" }),
      pv.kev ? el("li", null, [link(pv.kev.url, "CISA KEV"), " · catalog " + unknown(pv.kev.catalogVersion) + " · fetched " + fmtTime(pv.kev.fetchedAt)]) : null,
      el("li", { text: "FIRST EPSS · model date " + unknown(epss.date) }),
      el("li", { text: "Zero-day & exploit intelligence: Project Zero, ENISA EUVD, VulnCheck, Metasploit, Exploit-DB, PoC-in-GitHub · MITRE ATT&CK " + unknown(status && status.sources && status.sources.intel && status.sources.intel.attackVersion) }),
      pv.detections ? el("li", { text: "Nuclei templates · commit " + unknown(status && status.sources && status.sources.nucleiCommit) }) : null,
      status ? el("li", { text: "Catalog last updated " + fmtTime(status.lastSuccessAt) }) : null
    ])]));
    g3.push(el("div", { cls: "vv-grid" }, [l3, r3]));
    d.appendChild(group("sources-refs", "Sources and references", refs.length + " references", g3));

    // group 4: the validation playbook (deep links #playbook and #pb-step-N open it)
    d.appendChild(group("playbook-group", "Validation playbook: is " + r.cve + " really present here?", "advisory, installed software, configuration and exposure", [renderPlaybook(r)]));
    pbLink.addEventListener("click", function (ev) { ev.preventDefault(); var g = $("playbook-group"); g.open = true; g.scrollIntoView({ block: "start" }); });
    openHash();
  }

  // Deterministic rubric — mirrored in docs/THREATWATCH.md.
  function priority(r, e, exposure, crit) {
    var reasons = [], tier;
    var cv = r.cvss ? r.cvss.score : null, highE = e && e.percentile >= 0.95, exp = r.exploitStatus && r.exploitStatus.publicExploitReference;
    if (exposure === "none") return { tier: "Not applicable", window: "No action if the affected product isn’t deployed — confirm through inventory.", reasons: ["You selected “Not deployed”."] };
    var itw = !!(r.kev || (r.exploitation && r.exploitation.inTheWild));
    if (r.kev) reasons.push("Exploitation reported by CISA KEV.");
    else if (itw) reasons.push("Exploitation reported by " + r.exploitation.sources.map(function (s) { return s.source; }).join(", ") + ".");
    if (r.exploitation && r.exploitation.zeroDay) reasons.push("Exploited as a zero-day (Google Project Zero).");
    if (highE) reasons.push("EPSS in the top 5% of scored CVEs.");
    if (cv != null) reasons.push("CVSS " + cv + "."); else reasons.push("No CVSS score yet.");
    if (exp) reasons.push("Public exploit or PoC code available.");
    var t;
    if (itw && exposure !== "internal") t = 1;
    else if (cv >= 9 && exp && exposure === "internet") t = 1;
    else if (itw || highE || (cv >= 9 && exposure === "internet")) t = 2;
    else if (cv >= 7) t = 3;
    else t = 4;
    if (exposure === "unknown") reasons.push("Exposure unknown — treated as possibly internet-facing.");
    if (exposure === "internet") reasons.push("Internet-facing.");
    if (exposure === "internal") reasons.push("Internal only.");
    if (crit === "high" && t > 1) { t--; reasons.push("High asset criticality raised the tier."); }
    if (crit === "low" && t < 4 && !itw) { t++; reasons.push("Low asset criticality lowered the tier."); }
    tier = ["", "Tier 1 — Immediate", "Tier 2 — High", "Tier 3 — Planned", "Tier 4 — Monitor"][t];
    var win = ["", "Mitigate or isolate within 24–72 hours; patch as soon as a fix is validated.",
      "Remediate within about 7–14 days, or by the KEV due date if sooner.", "Remediate in the next scheduled patch cycle.",
      "Track for changes in exploitation, EPSS or exposure."][t];
    return { tier: tier, window: win, reasons: reasons };
  }

  function copy(text, btn) {
    var done = function () { btn.textContent = "Copied"; setTimeout(function () { btn.textContent = "Copy"; }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { btn.textContent = "Copy failed"; });
    else btn.textContent = "Copy unavailable";
  }

  // ------------------------------------------------------------------ validation playbook
  var ctx = { products: [], playbooks: {} };
  function download(name, text, type) {
    var blob = new Blob([text], { type: type || "text/plain" });
    var u = URL.createObjectURL(blob), a = el("a", { href: u, download: name });
    document.body.appendChild(a); a.click(); document.body.removeChild(a); setTimeout(function () { URL.revokeObjectURL(u); }, 1000);
  }
  function validTarget() { var t = (opts.target || "").trim(); return t && TARGET_RE.test(t) ? t : ""; }
  function chip(text, cls) { return el("span", { cls: "chip" + (cls ? " " + cls : ""), text: text }); }

  // ---- Assess: decision-ready vulnerability assessment
  var relCache = null, cveIdxCache = null;
  function assessContext(r) {
    var c = { epss: ep(r.cve), attackers: [], iocs: [] };
    return Promise.all([
      (relCache ? Promise.resolve(relCache) : getJSON("data/relationships.json").then(function (x) { relCache = x; return x; })).catch(function () { return null; }),
      (cveIdxCache ? Promise.resolve(cveIdxCache) : getJSON("data/cve-index.json").then(function (x) { cveIdxCache = x; return x; })).catch(function () { return null; })
    ]).then(function (res) {
      var rel = res[0], idx = res[1];
      ((idx && idx.cves && idx.cves[r.cve]) || []).forEach(function (a) { c.attackers.push({ name: a.name, via: a.technique ? a.technique.id : null }); });
      if (rel) {
        var nodes = {}; rel.nodes.forEach(function (n) { nodes[n.id] = n; });
        var cid = "c-" + r.cve, users = {};
        rel.edges.forEach(function (e) { if (e.target === cid) users[e.source] = 1; });
        rel.edges.forEach(function (e) { if (users[e.target] && e.relation === "attributed") users[e.source] = 1; });
        var names = {}; c.attackers.forEach(function (a) { names[a.name] = 1; });
        rel.nodes.forEach(function (n) { if (n.type === "actor" && names[n.label]) users[n.id] = 1; });
        rel.edges.forEach(function (e) {
          var o = nodes[e.target];
          if (users[e.source] && e.relation === "indicator" && o && o.type === "ioc")
            c.iocs.push({ type: o.iocType || "indicator", value: String(o.label).replace(/\./g, "[.]").replace(/^http/i, "hxxp"), source: (o.source || "") + (o.ref ? " " + o.ref : "") + " · " + ((nodes[e.source] || {}).label || "") });
        });
      }
      return c;
    });
  }
  // The exposure status is reported by the reader for the CVE on screen. It lives only in this variable: it is not
  // saved, not put in a URL and not sent anywhere. Opening a different CVE starts again at Unknown.
  var expState = { cve: null, status: "unknown" };
  function renderAssessment(r, btn) {
    var out = $("assess-out"), A = window.TWAssess; if (!out || !A) return;
    var openH = $("as-h");
    if (openH) { openH.focus(); return; }
    if (expState.cve !== r.cve) expState = { cve: r.cve, status: "unknown" };
    btn.disabled = true; btn.textContent = "Opening assessment…";
    assessContext(r).catch(function () { return { epss: ep(r.cve), attackers: [], iocs: [] }; }).then(function (ctx2) {
      ctx2.playbook = ctx.playbooks[r.cve] || null; ctx2.exposure = expState.status;
      var m = A.build(r, ctx2);
      out.textContent = "";
      var sel = el("select", { id: "as-exp", "aria-describedby": "as-exp-note" }, A.EXPOSURE.map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
      sel.value = m.exposure.status;
      var live = el("div", { cls: "assess-live", "aria-live": "polite" }), deferBox = el("div");
      function draw() {
        live.textContent = ""; live.appendChild(A.decisionDOM(m, el));
        deferBox.textContent = "";
        if (m.exposure.defer.length) deferBox.appendChild(el("details", { cls: "assess-more" }, [el("summary", { text: "When deferral can be justified" }),
          el("ul", null, m.exposure.defer.map(function (t) { return el("li", { text: t }); }))]));
      }
      sel.addEventListener("change", function () { expState.status = sel.value; A.setExposure(m, sel.value); draw(); });
      draw();
      var dl = el("button", { type: "button", cls: "btn", text: "Download (.html, printable to PDF)" });
      dl.addEventListener("click", function () { download(r.cve + "-vulnerability-assessment.html", A.toHTML(m), "text/html"); });
      var pr = el("button", { type: "button", cls: "btn secondary", text: "Print" });
      pr.addEventListener("click", function () { printAssess([assessNode(m)]); });
      var hide = el("button", { type: "button", cls: "btn secondary", text: "Close" });
      hide.addEventListener("click", function () { out.textContent = ""; var t = $("vv-triage"); if (t) t.classList.remove("open"); btn.focus(); });
      var why = m.decision.why.length ? m.decision.why : ["No exploitation, public exploit code or critical severity is recorded."];
      var h = el("h3", { id: "as-h", tabindex: "-1", text: (m.facts.product || r.cve) + " exposure decision" });
      out.appendChild(el("section", { cls: "card assess-card", id: "assessment", "aria-labelledby": "as-h" }, [
        el("p", { cls: "vv-label", text: "Vulnerability assessment · " + r.cve }),
        h,
        el("p", { cls: "assess-dec " + m.decision.level }, [el("strong", { text: "Public threat priority: " + m.decision.label }), " — " + m.decision.window]),
        el("label", { "for": "as-exp", cls: "assess-exp-l", text: "Exposure status in your environment" }),
        sel,
        el("p", { cls: "muted", id: "as-exp-note", text: "You report this; public data never sets it. It stays in this browser view: not saved, not added to links, not sent anywhere." }),
        live,
        el("div", { cls: "assess-ev" }, [
          deferBox,
          el("details", { cls: "assess-more" }, [el("summary", { text: "Why this public threat priority" }), el("ul", null, why.map(function (t) { return el("li", { text: t }); }))]),
          el("details", { cls: "assess-more" }, [el("summary", { text: "Full assessment: threat, exploits, hunting and remediation" }), A.sectionsDOM(m, el)]),
          el("details", { cls: "assess-more" }, [el("summary", { text: "References (" + m.references.length + ")" }), el("ol", null, m.references.map(function (u) { return el("li", null, [link(u)]); }))])]),
        el("p", { cls: "dl-row" }, [dl, " ", pr, " ", hide]),
        el("p", { cls: "muted", text: "Generated in your browser from the AEGIS record and public sources. Print and download include the exposure status you choose here." })]));
      var t = $("vv-triage"); if (t) t.classList.add("open");
      btn.disabled = false; btn.textContent = "Open vulnerability assessment →";
      h.focus();
    });
  }

  // ---- printing: the page layout hides its workspace when printed, so the assessment is copied into a
  // print-only container directly under <body> and only that container prints (tw-validate.css, body.assess-printing).
  function assessNode(m, multi) {
    return el("article", { cls: "assess-one" + (multi ? " assess-break" : "") }, [
      el("h2", { text: m.title }),
      window.TWAssess.toDOM(m, el),
      el("h4", { text: "References" }),
      el("ol", null, m.references.map(function (u) { return el("li", null, [link(u)]); }))]);
  }
  function printAssess(nodes) {
    var box = $("assess-print");
    if (!box) { box = el("div", { id: "assess-print" }); document.body.appendChild(box); }
    box.textContent = "";
    nodes.forEach(function (n) { box.appendChild(n); });
    box.appendChild(el("p", { cls: "muted", text: "AEGIS ThreatWatch · aegisdefensecyber.com/threatwatch · Prepared " + new Date().toISOString().slice(0, 10) + " from public data. Validate against your own inventory and the vendor advisory before acting." }));
    document.body.classList.add("assess-printing");
    setTimeout(function () { window.print(); }, 30);
  }
  window.addEventListener("afterprint", function () {
    document.body.classList.remove("assess-printing");
    var box = $("assess-print"); if (box) box.textContent = "";
  });

  // ---- Assess several CVEs at once: one combined report (summary of decisions, then each full assessment)
  var MULTI_MAX = 25, MULTI_FIND = /CVE-\d{4}-\d{4,}/gi;
  function parseCves(text) {
    var seen = {}, out = [];
    (String(text || "").match(MULTI_FIND) || []).forEach(function (c) { c = c.toUpperCase(); if (!seen[c]) { seen[c] = 1; out.push(c); } });
    return out;
  }
  function summaryTable(models) {
    var A = window.TWAssess;
    return el("div", { cls: "assess-tbl" }, [el("table", { cls: "assess-sum" }, [
      el("caption", { text: "Summary, most urgent first" }),
      el("thead", null, [el("tr", null, A.SUMMARY_COLS.map(function (c) { return el("th", { scope: "col", text: c }); }))]),
      el("tbody", null, A.summaryRows(models).map(function (r) {
        return el("tr", null, r.map(function (c, i) { return el("td", i === 0 ? { cls: "mono" } : null, [i === 0 ? el("a", { href: "?cve=" + c, text: c }) : c]); }));
      }))])]);
  }
  function renderMulti() {
    var root = $("multi-body"); if (!root || root.firstChild) return;
    var ta = el("textarea", { id: "multi-ids", rows: "3", spellcheck: "false", autocomplete: "off",
      placeholder: "CVE-2026-23871, CVE-2024-3400\nCVE-2021-26855 …  (paste any text: CVE IDs are picked out)" });
    var use = el("button", { type: "button", cls: "btn secondary", id: "multi-plan" });
    var go = el("button", { type: "button", cls: "btn", id: "multi-go", text: "Assess these vulnerabilities" });
    var msg = el("p", { cls: "muted", id: "multi-msg", "aria-live": "polite" });
    function count() {
      var n = parseCves(ta.value).length;
      msg.textContent = n ? n + " CVE" + (n === 1 ? "" : "s") + " found" + (n > MULTI_MAX ? ": only the first " + MULTI_MAX + " are assessed." : ".") : "";
      use.textContent = "Use my test plan (" + plan.length + ")"; use.disabled = !plan.length;
    }
    ta.addEventListener("input", count);
    use.addEventListener("click", function () { ta.value = plan.join("\n"); count(); });
    go.addEventListener("click", function () { runMulti(parseCves(ta.value)); });
    root.appendChild(el("label", { "for": "multi-ids", text: "CVE IDs (up to " + MULTI_MAX + ", separated by commas, spaces or new lines)" }));
    root.appendChild(ta);
    root.appendChild(el("p", { cls: "multi-actions" }, [go, " ", use]));
    root.appendChild(msg);
    root.appendChild(el("div", { id: "multi-out" }));
    count();
  }
  function runMulti(ids) {
    var out = $("multi-out"), go = $("multi-go"), msg = $("multi-msg"), A = window.TWAssess;
    if (!out || !A) return;
    if (!ids.length) { msg.textContent = "No CVE IDs found. Enter IDs such as CVE-2024-3400."; return; }
    ids = ids.slice(0, MULTI_MAX);
    go.disabled = true; go.textContent = "Assessing " + ids.length + " CVE" + (ids.length === 1 ? "" : "s") + "…";
    Promise.all(ids.map(getRecord)).then(function (recs) {
      var found = recs.filter(function (r) { return !r.missing; }), missing = recs.filter(function (r) { return r.missing; }).map(function (r) { return r.cve; });
      return Promise.all(found.map(function (r) { return assessContext(r).then(function (c) { return A.build(r, c); }); }))
        .then(function (models) { drawMulti(out, models, missing); });
    }).catch(function () {
      out.textContent = ""; out.appendChild(el("p", { cls: "notice", text: "The assessment could not be generated. Check your connection and try again." }));
    }).then(function () { go.disabled = false; go.textContent = "Assess these vulnerabilities"; });
  }
  function drawMulti(out, models, missing) {
    var A = window.TWAssess;
    out.textContent = "";
    if (!models.length) { out.appendChild(el("p", { cls: "notice", text: "None of these CVEs are in the AEGIS catalog: " + missing.join(", ") + "." })); return; }
    var sorted = A.sortModels(models), title = A.multiTitle(models), stamp = new Date().toISOString().slice(0, 10);
    var dl = el("button", { type: "button", cls: "btn", text: "Download report (.html, printable to PDF)" });
    dl.addEventListener("click", function () { download("aegis-vulnerability-assessment-" + models.length + "-cves-" + stamp + ".html", A.toHTMLMulti(models, missing), "text/html"); });
    var pr = el("button", { type: "button", cls: "btn secondary", text: "Print" });
    pr.addEventListener("click", function () {
      printAssess([el("h1", { text: title }), el("p", { text: "Prepared " + stamp + " by AEGIS ThreatWatch from public sources. " + A.multiCounts(models) + "." }),
        missing.length ? el("p", { cls: "muted", text: "Not in the AEGIS catalog, so not assessed: " + missing.join(", ") + "." }) : null,
        summaryTable(models)].filter(Boolean).concat(sorted.map(function (m) { return assessNode(m, true); })));
    });
    var hide = el("button", { type: "button", cls: "btn secondary", text: "Close" });
    hide.addEventListener("click", function () { out.textContent = ""; });
    var card = el("section", { cls: "card assess-card", "aria-labelledby": "multi-h" }, [
      el("h3", { id: "multi-h", text: title }),
      el("p", { text: A.multiCounts(models) + "." }),
      missing.length ? el("p", { cls: "notice", text: "Not in the AEGIS catalog, so not assessed: " + missing.join(", ") + "." }) : null,
      el("p", { cls: "muted", text: "Generated in your browser from the AEGIS records and public sources. Validate against your own inventory and the vendor advisories before acting." }),
      el("p", null, [dl, " ", pr, " ", hide]),
      summaryTable(models),
      el("h4", { text: "Full assessments" })]);
    sorted.forEach(function (m) {
      card.appendChild(el("details", { cls: "assess-item" }, [
        el("summary", null, [el("strong", { text: m.cve }), " " + (m.facts.product || "") + " · ", el("span", { cls: "assess-pill " + m.decision.level, text: m.decision.label })]),
        assessNode(m)]));
    });
    out.appendChild(card);
    card.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function renderPlaybook(r) {
    var P = window.TWPlaybook, m = P.build(r, ctx);
    var sec = el("section", { cls: "card playbook", id: "playbook", "aria-labelledby": "pbk-h" });
    sec.appendChild(el("h3", { id: "pbk-h", text: "Validation playbook: is " + r.cve + " really present here?" }));
    sec.appendChild(el("div", { cls: "chips" }, [
      m.curated ? chip("Reviewed by " + m.curated.reviewedBy + " · " + m.curated.lastReviewed, "det") : chip("Generated — not CVE-specific review", ""),
      chip(m.groups.length + " affected product" + (m.groups.length === 1 ? "" : "s"), ""),
      chip(r.detections.length ? r.detections.length + " remote check" + (r.detections.length > 1 ? "s" : "") : "No remote check indexed", r.detections.length ? "det" : "")
    ]));
    sec.appendChild(el("p", { text: "Three steps to confirm or rule out this vulnerability on your own assets, so false positives are closed before anyone patches or hunts. " +
      "The playbook answers “are we vulnerable?”; the threat hunt answers “have we been exploited?”. When it is present and reachable, go on to the hunt." }));
    sec.appendChild(el("ol", { cls: "pb-toc" }, P.STAGES.map(function (stg, i) { return el("li", null, [el("a", { href: "#pb-step-" + (i + 1), text: stg[1] })]); })));
    sec.appendChild(el("p", { cls: "muted", text: "Work top to bottom, least invasive first. Run only against systems you own or are authorized to test. Nothing you type here leaves your browser." }));
    var body = el("div");
    sec.appendChild(body);
    var tgt = el("input", { type: "text", id: "pbk-target", autocomplete: "off", spellcheck: "false", placeholder: "https://app.example.com or 203.0.113.10", value: opts.target });
    var tmsg = el("span", { cls: "muted" });
    tgt.addEventListener("input", function () { opts.target = tgt.value; drawSteps(); });

    function stageBox(i) {
      var stg = P.STAGES[i];
      return el("div", { cls: "stage pb-stage", id: "pb-step-" + (i + 1) }, [el("h4", { text: stg[1] }),
        el("p", null, [el("b", { text: "What to verify: " }), stg[2]]),
        el("p", { cls: "muted" }, [el("b", { text: "Tools and evidence: " }), stg[3]])]);
    }
    function stepNode(st, t) {
      var cmd = P.fill(st.cmd, t), isText = st.platform === "web-ui" || st.platform === "scanner" || (st.platform === "appliance-cli" && /→/.test(st.cmd));
      var cp = el("button", { type: "button", cls: "btn secondary copy", text: "Copy" });
      cp.addEventListener("click", function () { copy(cmd, cp); });
      var src = { curated: ["Reviewed by Aegis", "det"], library: ["Aegis product library", ""], generic: ["Generic — adjust names to your environment", "exp"],
        tool: [(st.tool || "Open-source tool") + " · open source", ""],
        nuclei: [st.reviewStatus === "reviewed" ? "Nuclei · reviewed by Aegis" : "Nuclei · community, not reviewed", st.reviewStatus === "reviewed" ? "det" : ""],
        "nmap-nse": ["Nmap official script", ""] }[st.source] || ["", ""];
      return el("div", { cls: "step" }, [
        el("div", { cls: "step-h" }, [el("strong", { text: st.title })]),
        el("div", { cls: "chips" }, [chip(P.PLATFORM[st.platform] || st.platform),
          chip(st.invasiveness === "intrusive" ? "Intrusive — needs approval" : st.invasiveness === "passive" ? "Read-only" : "Non-intrusive probe", st.invasiveness === "intrusive" ? "kev" : ""),
          src[0] ? chip(src[0], src[1]) : null, st.outOfBand ? chip("Out-of-band callback", "exp") : null]),
        isText ? el("p", { text: cmd }) : el("div", { cls: "cmdrow" }, [el("pre", { cls: "plan-cmd" }, [el("code", { text: cmd })]), cp]),
        el("p", { cls: "pn" }, [el("b", { text: "Positive: " }), st.positive]),
        el("p", { cls: "pn" }, [el("b", { text: "Negative: " }), st.negative]),
        st.url ? el("p", { cls: "muted" }, [link(st.url, "Review the check source before running it")]) : null
      ]);
    }

    // ---- step 1: the advisory (curated facts, vendor guidance, NVD ranges)
    var s1 = stageBox(0);
    if (m.curated) {
      s1.appendChild(el("p", { text: m.curated.summary }));
      if (m.curated.conditions) s1.appendChild(el("div", null, [el("strong", { text: "Prerequisites: vulnerable only when all of these are true" }),
        el("ul", { cls: "plain" }, m.curated.conditions.map(function (c) { return el("li", { text: c }); }))]));
      if (m.curated.fixedVersions) s1.appendChild(el("div", { cls: "tbl-wrap" }, [el("table", null, [
        el("caption", { text: "Affected and fixed builds" }),
        el("thead", null, [el("tr", null, ["Product", "Affected", "Fixed"].map(function (h) { return el("th", { scope: "col", text: h }); }))]),
        el("tbody", null, m.curated.fixedVersions.map(function (f) { return el("tr", null, [el("td", { text: f.product }), el("td", { cls: "mono", text: f.affected || "" }), el("td", { cls: "mono", text: f.fixed })]); }))])]));
    } else {
      s1.appendChild(el("p", { cls: "notice", text: "No Aegis-reviewed playbook for this CVE yet. The facts below come from NVD and vendor feeds: read the vendor advisory itself for prerequisites and fixed builds." }));
      if (m.groups.length) s1.appendChild(el("div", { cls: "tbl-wrap" }, [el("table", null, [
        el("caption", { text: "Affected versions (NVD)" }),
        el("thead", null, [el("tr", null, ["Product", "Affected versions"].map(function (h) { return el("th", { scope: "col", text: h }); }))]),
        el("tbody", null, m.groups.map(function (g) { return el("tr", null, [el("td", { text: g.name }), el("td", { cls: "mono", text: g.ranges.join("; ") })]); }))])]));
    }
    if (m.others.length) s1.appendChild(el("p", { cls: "muted", text: "Also listed by NVD — check with the vendor or distribution advisory: " +
      m.others.map(function (g) { return g.name + " (" + g.ranges.join("; ") + ")"; }).join(", ") + "." }));
    var vg = window.TWAssess ? window.TWAssess.vendorGuidance(r) : null;
    if (vg) {
      var links = vg.advisories.filter(function (a) { return a.url; }).map(function (a) {
        return el("li", null, [link(a.url, (a.vendor || "Vendor") + (a.id ? " " + a.id : "")), el("span", { cls: "muted", text: (a.title ? " · " + a.title : "") + (a.released ? " · " + a.released : "") + (a.fixes.length ? " · fix: " + a.fixes.map(function (f) { return f.text || "see advisory"; }).join("; ") : "") })]);
      }).concat(vg.vendorLinks.map(function (u) { return el("li", null, [link(u)]); }));
      vg.searches.forEach(function (x) { links.push(el("li", null, [link(x.url, "Search " + x.host + " for " + r.cve + " (workaround and detection notes)")])); });
      s1.appendChild(el("h5", { text: "Vendor and distribution advisories" }));
      s1.appendChild(links.length ? el("ul", { cls: "plain" }, links) : el("p", { cls: "muted", text: "No vendor advisory is recorded for " + r.cve + " yet. Check the vendor directly; do not assume no fix exists." }));
      if (vg.packages.length) {
        var txt = vg.packages.map(function (x) { return "# " + x.platform + " — " + x.source + (x.fixed ? "\n# fixed: " + x.fixed : "") + "\n" + x.command; }).join("\n\n");
        var cpv = el("button", { type: "button", cls: "btn secondary copy", text: "Copy" });
        cpv.addEventListener("click", function () { copy(txt, cpv); });
        s1.appendChild(el("h5", { text: "Fixed package releases named by distribution advisories (use in step 2)" }));
        s1.appendChild(el("div", { cls: "cmdrow" }, [el("pre", { cls: "plan-cmd" }, [el("code", { text: txt })]), cpv]));
      }
    }
    s1.appendChild(el("p", { cls: "muted", text: "Write down before moving on: the affected product and edition, the vulnerable and fixed builds (for Linux, the exact fixed package release), and every prerequisite." }));
    body.appendChild(s1);

    // ---- steps 2, 3 and 5 hold commands and are redrawn when the target changes
    var s2 = stageBox(1), s3 = stageBox(2);
    var s2b = el("div"), s3b = el("div");
    s2.appendChild(s2b);
    s3.appendChild(el("div", { cls: "pbk-target" }, [el("label", { "for": "pbk-target", text: "Target for network checks (optional; stays in your browser and fills HOST/TARGET in the commands)" }), tgt, tmsg]));
    s3.appendChild(s3b);
    function drawSteps() {
      var t = validTarget();
      tmsg.textContent = opts.target && !t ? " Use a single hostname, IP or http(s) URL." : "";
      [[s2b, "installed", "No inventory check is recorded. Use your package manager or asset inventory to read the exact build."],
       [s3b, "exposure", "No CVE-specific configuration check is recorded. Use the prerequisites from step 1 and review the configuration and firewall rules directly."]].forEach(function (x) {
        x[0].textContent = "";
        var list = m.steps[x[1]];
        if (!list.length && x[2]) x[0].appendChild(el("p", { cls: "muted", text: x[2] }));
        // reviewed steps first, then the open-source tools, then product-specific checks (folded when long)
        var rank = function (st) { return st.source === "curated" ? 0 : st.source === "tool" ? 1 : 2; };
        var sorted = list.slice().sort(function (a, b) { return rank(a) - rank(b); });
        var rest = sorted.filter(function (st) { return rank(st) === 2; });
        sorted.filter(function (st) { return rank(st) < 2 || rest.length <= 6; }).forEach(function (st) { x[0].appendChild(stepNode(st, t)); });
        if (rest.length > 6) {
          var det = el("details", { cls: "pb-more" }, [el("summary", { text: "Product-specific checks (" + rest.length + ") from the Aegis product library and public checks" })]);
          rest.forEach(function (st) { det.appendChild(stepNode(st, t)); });
          x[0].appendChild(det);
        }
      });
    }
    drawSteps();
    body.appendChild(s2);
    body.appendChild(s3);

    body.appendChild(handoff(r, m));
    if (m.curated && m.curated.notes) body.appendChild(el("ul", { cls: "plain muted" }, m.curated.notes.map(function (x) { return el("li", { text: x }); })));
    if (m.curated) body.appendChild(el("p", { cls: "muted" }, ["Playbook sources: "].concat(m.curated.sources.map(function (u, i) { return el("span", null, [i ? " · " : "", link(u, u.replace(/^https:\/\//, "").split("/")[0])]); }))));

    var dmd = el("button", { type: "button", cls: "btn", text: "Download playbook checklist (.md)" });
    dmd.addEventListener("click", function () { download(r.cve + "-validation-playbook.md", P.md([m], { target: validTarget() }), "text/markdown"); });
    var dsh = el("button", { type: "button", cls: "btn secondary", text: "Download Linux check script (.sh)" });
    dsh.addEventListener("click", function () { download("aegis-validate-" + r.cve + ".sh", P.bash([m], {}), "text/x-shellscript"); });
    var ps = P.ps1([m]);
    var dps = ps ? el("button", { type: "button", cls: "btn secondary", text: "Download Windows check script (.ps1)" }) : null;
    if (dps) dps.addEventListener("click", function () { download("aegis-validate-" + r.cve + ".ps1", ps, "text/plain"); });
    sec.appendChild(el("p", { cls: "dl-row" }, [dmd, " ", dsh, dps ? " " : null, dps]));
    sec.appendChild(el("p", { cls: "muted", text: "The check scripts are read-only: they run only local version, package and configuration queries, make no network connections and change nothing. Review them before running." }));
    return sec;
  }

  // Link into the threat hunt for this CVE. From an investigation, go back to it at stage 7 (validate findings);
  // otherwise open a new one at stage 5 (logs and detection rules), where checking for exploitation starts.
  function huntLink(cve) {
    if (!window.TWInv) return null;
    var p = new URLSearchParams(location.search), back = window.TWInv.canon(p.get("inv")) === cve;
    return window.TWInv.mapUrl(cve, back ? { from: p.get("from"), ref: p.get("ref"), stage: 7 } : { from: "validate", ref: cve, stage: 5 });
  }

  // After step 3: the next question (was it exploited?) belongs to the threat hunt.
  function handoff(r, m) {
    var href = huntLink(r.cve), box = el("div", { cls: "vd-handoff go", id: "pb-next" });
    box.appendChild(el("h5", { text: "Next: was it exploited? Continue in the threat hunt" }));
    box.appendChild(el("ul", { cls: "plain" }, [
      el("li", null, [el("strong", { text: "Not affected " }), "(build outside the affected range, distribution fix installed, or a prerequisite absent): close the finding with the evidence from steps 2 and 3. A scanner finding is a false positive."]),
      el("li", null, [el("strong", { text: "Present and reachable, or still unclear: " }), "hunt your own telemetry for exploitation on those assets, from the earliest exploitation report or the date the vulnerable build was deployed. Being vulnerable is not evidence of compromise."])]));
    if (r.kev) box.appendChild(el("p", { text: "CISA KEV lists " + r.cve + " as exploited in the wild" + (r.kev.dateAdded ? " (added " + r.kev.dateAdded + ")" : "") + "." }));
    if (m.huntIndicators.length) box.appendChild(el("p", { cls: "muted", text: "This CVE's reviewed playbook lists " + m.huntIndicators.length + " exploitation indicator" + (m.huntIndicators.length > 1 ? "s" : "") + "; they are in the hunt's logs and detection rules stage." }));
    if (href) box.appendChild(el("p", null, [el("a", { cls: "btn", href: href, text: "Hunt for exploitation of " + r.cve + " →" })]));
    return box;
  }

  // ------------------------------------------------------------------ controlled test plan
  // Built entirely in the browser. Nothing (targets, CVEs, attestations) is sent anywhere.
  var PLAN_MAX = 25, PLAN_KEY = "tw-test-plan", plan = [], recCache = {};
  var TARGET_RE = /^(https?:\/\/)?(\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(:\d{1,5})?(\/[A-Za-z0-9._~\/-]*)?$/;
  try { plan = (JSON.parse(localStorage.getItem(PLAN_KEY) || "[]") || []).filter(function (c) { return CVE_RE.test(c); }).slice(0, PLAN_MAX); } catch (e) { plan = []; }
  function savePlan() { try { localStorage.setItem(PLAN_KEY, JSON.stringify(plan)); } catch (e) { /* storage unavailable: plan lasts this visit */ } }
  function inPlan(c) { return plan.indexOf(c) >= 0; }
  function togglePlan(c) {
    if (inPlan(c)) plan.splice(plan.indexOf(c), 1); else if (plan.length < PLAN_MAX) plan.push(c);
    savePlan(); renderPlan(); if (!current()) renderResults();
    var u = $("multi-plan"); if (u) { u.textContent = "Use my test plan (" + plan.length + ")"; u.disabled = !plan.length; }
  }
  function getRecord(c) {
    if (recCache[c]) return Promise.resolve(recCache[c]);
    return getJSON("data/cves/" + c.split("-")[1] + "/" + c + ".json").then(function (r) { recCache[c] = r; return r; })
      .catch(function () { return { cve: c, missing: true, detections: [] }; });
  }
  var opts = { target: "", intrusive: false, oast: false, rate: "10", operator: "", authRef: "", a1: false, a2: false, a3: false, a4: false };

  function planRows(records) {
    return records.map(function (r) {
      var t = (r.detections || []).filter(function (x) { return x.method === "nuclei" && x.reviewStatus !== "rejected"; });
      var runnable = t.filter(function (x) { return (opts.intrusive || x.invasiveness !== "intrusive") && (opts.oast || !x.outOfBand); });
      var reason = r.missing ? "Not in catalog" : !t.length ? "No public template — use an inventory/version check"
        : !runnable.length ? (t.some(function (x) { return x.invasiveness === "intrusive"; }) && !opts.intrusive ? "Skipped: only intrusive template(s)" : "Skipped: needs out-of-band callbacks")
        : "Included";
      return { r: r, templates: t, runnable: runnable, included: runnable.length > 0, reason: reason };
    });
  }

  function buildCommand(rows, stamp) {
    var ids = rows.filter(function (x) { return x.included; }).map(function (x) { return x.r.cve; });
    var t = opts.target.trim();
    var lines = [
      "# Aegis ThreatWatch controlled test — generated " + stamp,
      "# Scope: " + ids.length + " CVE template(s) only. Run ONLY against systems you are authorized to test.",
      t ? null : "# targets.txt must list one authorized target per line, nothing else.",
      "nuclei -ut   # install/update templates first",
      "nuclei -id " + ids.join(",") + " \\",
      t ? "  -u '" + t + "' \\" : "  -l targets.txt \\"
    ].filter(function (x) { return x !== null; });
    var flags = [];
    if (!opts.intrusive) flags.push("-etags intrusive,dos,fuzz");
    if (!opts.oast) flags.push("-ni");
    if (flags.length) lines.push("  " + flags.join(" ") + " \\");
    lines.push("  -rl " + opts.rate + " -c 5 -timeout 10 \\");
    lines.push("  -jsonl -o aegis-controlled-test-" + stamp.slice(0, 16).replace(/[-:T]/g, "") + ".jsonl");
    return { ids: ids, text: lines.join("\n") };
  }

  function renderPlan() {
    var j = $("plan-jump"); if (j) j.textContent = "Controlled test plan (" + plan.length + ")";
    var root = $("plan-body"); if (!root) return;
    if (!plan.length) {
      root.textContent = "";
      root.appendChild(el("p", { cls: "muted", text: "No CVEs selected yet. Tick the Plan box in the search results, or use “Add to controlled test plan” on a CVE page. Up to " + PLAN_MAX + " CVEs." }));
      return;
    }
    Promise.all(plan.map(getRecord)).then(function (records) { drawPlan(root, planRows(records)); });
  }

  function drawPlan(root, rows) {
    root.textContent = "";
    // selected CVEs
    root.appendChild(el("div", { cls: "tbl-wrap" }, [el("table", null, [
      el("caption", { text: plan.length + " of " + PLAN_MAX + " CVEs selected. Only these are tested." }),
      el("thead", null, [el("tr", null, ["CVE", "Product", "Public check", "In this test", ""].map(function (h) { return el("th", { scope: "col", text: h }); }))]),
      el("tbody", null, rows.map(function (x) {
        var rm = el("button", { type: "button", cls: "btn secondary copy", text: "Remove", "aria-label": "Remove " + x.r.cve + " from plan" });
        rm.addEventListener("click", function () { togglePlan(x.r.cve); });
        var t0 = x.templates[0];
        return el("tr", null, [
          el("td", { cls: "mono" }, [el("a", { href: "?cve=" + x.r.cve, text: x.r.cve })]),
          el("td", { text: [x.r.vendor, x.r.product].filter(Boolean).join(" ") || "Unknown" }),
          el("td", { text: t0 ? "Nuclei" + (x.templates.length > 1 ? " ×" + x.templates.length : "") + " · " +
            (t0.invasiveness === "intrusive" ? "intrusive" : "not tagged intrusive") + (t0.outOfBand ? " · out-of-band" : "") +
            (t0.reviewStatus === "reviewed" ? " · reviewed by Aegis" : " · not reviewed by Aegis") : "None" }),
          el("td", null, [el("span", { cls: "badge " + (x.included ? "b-ok" : "b-neutral"), text: x.included ? "Included" : "Not run" }), " ", x.included ? "" : x.reason]),
          el("td", null, [rm])
        ]);
      }))])]));
    var clear = el("button", { type: "button", cls: "btn secondary", text: "Clear plan" });
    clear.addEventListener("click", function () { plan = []; savePlan(); renderPlan(); if (!current()) renderResults(); });
    var asAll = el("button", { type: "button", cls: "btn", text: "Assess all " + plan.length + " CVE" + (plan.length === 1 ? "" : "s") + " in this plan" });
    asAll.addEventListener("click", function () {
      var ta = $("multi-ids"); if (ta) { ta.value = plan.join("\n"); ta.dispatchEvent(new Event("input")); }
      runMulti(plan.slice());
      var sec = $("multi"); if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    root.appendChild(el("p", null, [asAll, " ", clear]));

    // options
    var tgt = el("input", { type: "text", id: "plan-target", autocomplete: "off", spellcheck: "false", placeholder: "https://app.example.com or 203.0.113.10", value: opts.target });
    var tgtMsg = el("span", { cls: "muted", id: "plan-target-msg" });
    var intr = el("input", { type: "checkbox", id: "plan-intr" }); intr.checked = opts.intrusive;
    var oast = el("input", { type: "checkbox", id: "plan-oast" }); oast.checked = opts.oast;
    var rate = el("select", { id: "plan-rate" }, ["5", "10", "25"].map(function (v) { var o = el("option", { value: v, text: v + " requests/second" }); if (v === opts.rate) o.selected = true; return o; }));
    root.appendChild(el("fieldset", { cls: "card plan-fs" }, [el("legend", { text: "Test options" }),
      el("label", { "for": "plan-target", text: "Target (optional — stays in your browser; leave blank to use a targets.txt file)" }), tgt, tgtMsg,
      el("label", { cls: "chk" }, [intr, " Include templates tagged intrusive / DoS / fuzz (off by default; needs owner approval and a maintenance window)"]),
      el("label", { cls: "chk" }, [oast, " Allow out-of-band callbacks (off by default; sends interaction data to an external OAST server)"]),
      el("label", { "for": "plan-rate", text: "Rate limit" }), rate]));

    // attestation
    var a = [["a1", "I own the target system(s) or have explicit written authorization to test them."],
             ["a2", "The test stays within the agreed scope and time window, and the system owner and security operations have been told."],
             ["a3", "I understand checks send real network requests that can trigger alerts or affect fragile systems."],
             ["a4", "I will treat any positive result as suspected until a qualified person confirms it, and I accept the disclaimer below."]];
    var boxes = a.map(function (x) { var c = el("input", { type: "checkbox", id: "plan-" + x[0] }); c.checked = opts[x[0]]; return [x[0], c, x[1]]; });
    var op = el("input", { type: "text", id: "plan-op", autocomplete: "name", value: opts.operator, placeholder: "Your name" });
    var ref = el("input", { type: "text", id: "plan-ref", autocomplete: "off", value: opts.authRef, placeholder: "e.g. ROE-2026-014 or change ticket" });
    root.appendChild(el("fieldset", { cls: "card plan-fs" }, [el("legend", { text: "Authorization (required)" })]
      .concat(boxes.map(function (b) { return el("label", { cls: "chk" }, [b[1], " " + b[2]]); }))
      .concat([el("label", { "for": "plan-op", text: "Tester name (required, for your record)" }), op,
               el("label", { "for": "plan-ref", text: "Authorization reference (optional)" }), ref])));

    var models = rows.filter(function (x) { return !x.r.missing; }).map(function (x) { return window.TWPlaybook.build(x.r, ctx); });
    if (models.length) {
      var b1 = el("button", { type: "button", cls: "btn secondary", text: "Download combined playbook (.md)" });
      b1.addEventListener("click", function () { download("aegis-validation-playbook-" + new Date().toISOString().slice(0, 10) + ".md", window.TWPlaybook.md(models, { target: validTarget(), tester: opts.operator.trim() }), "text/markdown"); });
      var b2 = el("button", { type: "button", cls: "btn secondary", text: "Download combined Linux check script (.sh)" });
      b2.addEventListener("click", function () { download("aegis-validate-plan.sh", window.TWPlaybook.bash(models, {}), "text/x-shellscript"); });
      var ps = window.TWPlaybook.ps1(models), b3 = null;
      if (ps) { b3 = el("button", { type: "button", cls: "btn secondary", text: "Download combined Windows script (.ps1)" }); b3.addEventListener("click", function () { download("aegis-validate-plan.ps1", ps); }); }
      root.appendChild(el("div", { cls: "card" }, [el("h3", { text: "Validation playbooks for this plan" }),
        el("p", { cls: "muted", text: "Three-step checklist for every selected CVE (advisory → installed software → configuration and exposure), plus read-only scripts that collect version and configuration evidence on each host." }),
        el("p", { cls: "dl-row" }, [b1, " ", b2, b3 ? " " : null, b3])]));
    }
    var out = el("div", { id: "plan-out", "aria-live": "polite" });
    root.appendChild(out);

    function update() {
      opts.target = tgt.value; opts.intrusive = intr.checked; opts.oast = oast.checked; opts.rate = rate.value;
      opts.operator = op.value; opts.authRef = ref.value;
      boxes.forEach(function (b) { opts[b[0]] = b[1].checked; });
      var rows2 = planRows(rows.map(function (x) { return x.r; }));
      var tOk = !opts.target.trim() || TARGET_RE.test(opts.target.trim());
      tgtMsg.textContent = tOk ? "" : " Use a single hostname, IP address or http(s) URL — no spaces or special characters.";
      out.textContent = "";
      var attested = boxes.every(function (b) { return b[1].checked; }) && opts.operator.trim().length > 1;
      var runnable = rows2.filter(function (x) { return x.included; }).length;
      if (!attested) { out.appendChild(el("p", { cls: "notice", text: "Tick all four authorization statements and enter your name to generate the test." })); return; }
      if (!tOk) { out.appendChild(el("p", { cls: "notice", text: "Fix the target before generating the test." })); return; }
      if (!runnable) { out.appendChild(el("p", { cls: "notice", text: "None of the selected CVEs has a public template that fits these options. Use inventory and version checks instead (see How to validate safely)." })); return; }
      var stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
      var cmd = buildCommand(rows2, stamp);
      var pre = el("pre", { cls: "plan-cmd", tabindex: "0", "aria-label": "Generated command" }, [el("code", { text: cmd.text })]);
      var cp = el("button", { type: "button", cls: "btn", text: "Copy command" });
      cp.addEventListener("click", function () { copy(cmd.text, cp); });
      var dl = el("button", { type: "button", cls: "btn secondary", text: "Download test record (.json)" });
      dl.addEventListener("click", function () {
        var rec = {
          record: "Aegis ThreatWatch controlled test plan", generatedAt: stamp, tester: opts.operator.trim(),
          authorizationReference: opts.authRef.trim() || null,
          attestations: a.map(function (x) { return x[1]; }),
          scope: { targets: opts.target.trim() ? [opts.target.trim()] : "targets.txt (authorized targets only)",
                   cves: rows2.map(function (x) { return { cve: x.r.cve, included: x.included, reason: x.reason,
                     templates: x.runnable.map(function (t) { return { path: t.path, invasiveness: t.invasiveness, outOfBand: t.outOfBand, reviewStatus: t.reviewStatus }; }) }; }) },
          options: { includeIntrusive: opts.intrusive, allowOutOfBand: opts.oast, rateLimitPerSecond: Number(opts.rate) },
          command: cmd.text,
          templatesIndexedCommit: (status && status.sources && status.sources.nucleiCommit) || null,
          resultHandling: "Positive results are suspected findings until confirmed by a qualified person. No result does not prove the system is not vulnerable.",
          note: "Generated in the browser. Aegis did not run this test and received none of this information."
        };
        var blob = new Blob([JSON.stringify(rec, null, 2)], { type: "application/json" });
        var u = URL.createObjectURL(blob), aEl = el("a", { href: u, download: "aegis-controlled-test-" + stamp.slice(0, 10) + ".json" });
        document.body.appendChild(aEl); aEl.click(); document.body.removeChild(aEl); setTimeout(function () { URL.revokeObjectURL(u); }, 1000);
      });
      out.appendChild(el("h3", { text: "Your controlled test (" + cmd.ids.length + " CVE" + (cmd.ids.length > 1 ? "s" : "") + ")" }));
      out.appendChild(pre);
      out.appendChild(el("p", null, [cp, " ", dl]));
      out.appendChild(el("ul", { cls: "plain muted" }, [
        el("li", { text: "-id limits the run to the selected CVE templates only; nothing else is tested." }),
        el("li", { text: (opts.intrusive ? "Intrusive templates are INCLUDED. " : "-etags excludes intrusive, DoS and fuzzing templates. ") + (opts.oast ? "Out-of-band callbacks are ALLOWED." : "-ni disables out-of-band callbacks.") }),
        el("li", { text: "Templates were indexed by Aegis at commit " + ((status && status.sources && status.sources.nucleiCommit) || "unknown") + "; your local templates may be newer. Review each template before running it." }),
        el("li", { text: "Record the results file with your test record. Treat findings as suspected until confirmed, and re-test after remediation." })
      ]));
    }
    [tgt, op, ref].forEach(function (i) { i.addEventListener("input", update); });
    [intr, oast, rate].concat(boxes.map(function (b) { return b[1]; })).forEach(function (i) { i.addEventListener("change", update); });
    update();
  }

  // ------------------------------------------------------------------ boot
  function renderStatus() {
    var s = $("vv-status"); s.textContent = "";
    if (!idx) { s.textContent = "The CVE catalog hasn’t been published yet. It appears after the first scheduled run."; return; }
    var age = status && status.lastSuccessAt ? (Date.now() - Date.parse(status.lastSuccessAt)) / 36e5 : null;
    s.appendChild(el("span", { cls: "badge " + (age != null && age > STALE_HOURS ? "b-urgent" : "b-ok"), text: age != null && age > STALE_HOURS ? "Stale" : "Current" }));
    s.appendChild(document.createTextNode(" " + idx.count.toLocaleString() + " CVEs in the catalog · updated " + fmtTime((status && status.lastSuccessAt) || idx.generatedAt) +
      " · EPSS model date " + (epss.date || "unknown") + ". " + ((status && status.coverage) || "") +
      " The total stays near the same number because new CVEs are added each update while ones older than 90 days (and not exploited) roll off." +
      " Any CVE outside the catalog can still be searched: it is fetched live from the official CVE List." +
      (F.indexOf("tier") >= 0 ? " The list shows tracked CVEs by default (AEGIS rating Emerging or higher: anything in KEV, exploited, with a public PoC or likely to be exploited, whatever its CVSS, plus high-consequence flaws). Choose “All screened CVEs” to see the rest." : "")));
    if (status && status.ok === false) s.appendChild(el("span", { cls: "notice", text: " The latest refresh failed checks; the last verified catalog is shown." }));
  }

  ["vf-tier", "vf-sev", "vf-epss", "vf-kev", "vf-det", "vf-exp", "vf-zd", "vf-itw", "vf-att", "vf-adv", "vf-vonly", "vf-new"].forEach(function (id) { if ($(id)) $(id).addEventListener("change", function () { page = 0; renderResults(); }); });
  $("vv-q").addEventListener("input", function () { page = 0; if (!current()) renderResults(); suggest(); });
  // vendor / product suggestions from the NVD CPE dictionary (data/cpe/<first letter>.json, loaded on demand)
  var cpeCache = {}, sugT = null;
  function suggest() {
    clearTimeout(sugT);
    sugT = setTimeout(function () {
      var q = $("vv-q").value.trim().toLowerCase().replace(/\s+/g, "_"), dl = $("vv-suggest");
      if (q.length < 2 || /^cve-/.test(q)) { dl.textContent = ""; return; }
      var b = /[a-z0-9]/.test(q[0]) ? q[0] : "_";
      (cpeCache[b] = cpeCache[b] || getJSON("data/cpe/" + b + ".json").catch(function () { return { vendors: {} }; })).then(function (d) {
        if ($("vv-q").value.trim().toLowerCase().replace(/\s+/g, "_") !== q) return;
        // major vendors/products that have CVEs in the catalog, most CVEs first
        var parts = q.split("_"), rest = parts.slice(1).join("_"), out = [], vendors = d.vendors || {};
        Object.keys(vendors).forEach(function (v) {
          var info = vendors[v];
          if (v.indexOf(q) === 0) out.push([v.replace(/_/g, " "), info.n + 1e6]);
          if (v.indexOf(parts[0]) !== 0) return;
          (info.products || []).forEach(function (pc) {
            var full = v + "_" + pc[0];
            if (full.indexOf(q) === 0 || (v === parts[0] && rest && pc[0].indexOf(rest) >= 0))
              out.push([(v + " " + pc[0]).replace(/_/g, " "), pc[1]]);
          });
        });
        out.sort(function (a, b) { return b[1] - a[1]; });
        out = out.map(function (x) { return x[0]; });
        dl.textContent = "";
        out.slice(0, 40).forEach(function (s) { dl.appendChild(el("option", { value: s })); });
      });
    }, 180);
  }
  $("vv-filters").addEventListener("submit", function (e) { e.preventDefault(); });
  $("vf-reset").addEventListener("click", function () { $("vv-filters").reset(); $("vv-q").value = ""; page = 0; userSorted = false; sortKey = "published"; sortDir = -1; renderResults(); });
  $("vv-search").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var q = $("vv-q").value.trim().toUpperCase();
    if (CVE_RE.test(q)) { go(q, true); return; }
    page = 0; if (current()) go("", true); renderResults();
  });

  Promise.all([
    getJSON("data/cves/index.json").catch(function () { return null; }),
    getJSON("data/cves/epss.json").catch(function () { return { scores: {} }; }),
    getJSON("data/cves/status.json").catch(function () { return null; }),
    getJSON("data/latest.json").catch(function () { return null; }),
    getJSON("data/validation/products.json").catch(function () { return { products: [] }; }),
    getJSON("data/validation/playbooks.json").catch(function () { return { playbooks: [] }; }),
    getJSON("data/validation/scoring.json").catch(function () { return null; })
  ]).then(function (res) {
    scoring = res[6];
    idx = res[0]; epss = res[1] || { scores: {} }; status = res[2];
    ctx.products = (res[4] && res[4].products) || [];
    (res[5] && res[5].playbooks || []).forEach(function (p) { ctx.playbooks[p.cve] = p; });
    if (status && res[3]) status.latestEdition = res[3].edition;
    if (idx) F = idx.fields;
    initSort();
    renderStatus();
    if (idx) renderResults(); else $("vv-count").textContent = "";
    if (window.TWInv) window.TWInv.returnBar();   // opened from an investigation: offer the way back
    route();
    renderMulti();
    renderPlan();
  });
})();
