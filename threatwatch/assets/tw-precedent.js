/* AEGIS attack precedent: has this CVE, or its type of vulnerability, been used in recorded attacks?
 * Reads the public enrichment in data/incidents/ (cve-, cwe-history.json). Used by the CVE page (validate.html) and
 * the Investigation Center (map.html). Everything is rendered as text; links must be https.
 * window.TWPrecedent = { load(), assess(cve, info, data), render(result, opts), rationale(result) }
 */
(function () {
  "use strict";
  var base = (function () {
    var s = document.currentScript && document.currentScript.src;
    return s ? s.replace(/assets\/tw-precedent\.js.*$/, "") : "";
  })();
  var P = null;
  function J(u) { return fetch(base + u, { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }); }
  function load() {
    P = P || Promise.all([J("data/incidents/cve-history.json").catch(function () { return null; }),
                          J("data/incidents/cwe-history.json").catch(function () { return null; })])
      .then(function (r) { return { cves: (r[0] && r[0].cves) || {}, cwes: (r[1] && r[1].cwes) || {}, ok: !!(r[0] || r[1]) }; });
    return P;
  }
  function label(v, p) { v = v || ""; p = p || ""; return v && p.toLowerCase().indexOf(v.toLowerCase()) === 0 ? p : [v, p].filter(Boolean).join(" "); }
  function n(x, one, many) { return x + " " + (x === 1 ? one : (many || one + "s")); }
  function top(list, k) { return (list || []).slice(0, k || 3).map(function (x) { return x[0] + " (" + x[1] + ")"; }).join(", "); }

  // info: {vendor, product, cwes, kev: {dateAdded, ransomware}}
  function assess(cve, info, data) {
    info = info || {};
    var h = data.cves[cve] || null, kev = info.kev || (h && h.kev) || null;
    var weak = (info.cwes || []).map(function (c) { return data.cwes[c]; }).filter(Boolean)
      .sort(function (a, b) { return (b.exploitedCves || 0) - (a.exploitedCves || 0); });
    var w = weak[0] || null;
    var direct = !!(h && h.incidents) || !!kev;
    var typeUsed = !!(w && ((w.exploitedCves || 0) > 0 || (w.incidents || 0) > 0));
    var examples = [];
    if (w) (w.topCves || []).forEach(function (t) {
      if (t[0] === cve || examples.length >= 3) return;
      var o = data.cves[t[0]] || {};
      examples.push({ cve: t[0], label: label(o.vendor, o.product), incidents: o.incidents || t[1] || 0,
        ransomware: !!(o.kev && o.kev.ransomware === "known") });
    });
    var level = direct ? "used" : typeUsed ? "type" : "none";
    return { cve: cve, info: info, history: h, kev: kev, weakness: w, examples: examples, level: level,
      label: level === "used" ? "Used in recorded attacks" : level === "type" ? "Its type of vulnerability has been used in attacks" : "No recorded attack precedent" };
  }

  function cveLines(a) {
    var h = a.history, out = [];
    if (h && h.incidents) {
      out.push("Linked to " + n(h.incidents, "recorded cyber incident") + " (" + h.firstSeen + " to " + h.lastSeen + ")" +
        (h.byType && h.byType.length ? ", mostly " + top(h.byType, 2).toLowerCase() : "") + ".");
      if (h.bySector && h.bySector.length) out.push("Sectors hit: " + top(h.bySector, 3) + ".");
      if (h.actors && h.actors.length) out.push("Actors named: " + top(h.actors, 3) + ".");
      if (h.recordsExposed) out.push(h.recordsExposed.toLocaleString("en-US") + " records reported exposed.");
    }
    if (a.kev) out.push("CISA lists it as exploited in the wild (KEV, added " + a.kev.dateAdded + ")" +
      (a.kev.ransomware === "known" ? ", with known use in ransomware campaigns." : "."));
    return out;
  }
  function typeLines(a) {
    var w = a.weakness, out = [];
    if (!w) return out;
    var name = w.cwe + (w.name ? " (" + w.name + ")" : "");
    out.push(name + ": " + n(w.exploitedCves || 0, "CVE") + " of this type known exploited" +
      ((w.ransomwareCves || 0) ? ", " + w.ransomwareCves + " used by ransomware" : "") +
      ((w.incidents || 0) ? "; " + n(w.incidents, "recorded incident") + (w.byType && w.byType.length ? ", mostly " + top(w.byType, 2).toLowerCase() : "") : "") + ".");
    if (a.examples.length) out.push("Precedents: " + a.examples.map(function (e) {
      return e.cve + (e.label ? " (" + e.label + (e.incidents ? ", " + n(e.incidents, "incident") : "") + (e.ransomware ? ", ransomware" : "") + ")" : "");
    }).join("; ") + ".");
    return out;
  }

  function rationale(a, asOf) {
    var nm = label(a.info.vendor, a.info.product), subject = a.cve + (nm ? " (" + nm + ")" : "");
    var parts = ["Remediation justification for " + subject + "."];
    var c = cveLines(a), t = typeLines(a);
    if (c.length) parts.push("This vulnerability has been used in attacks: " + c.join(" "));
    var smp = listed(a, 3);
    if (smp.length) parts.push((smp.length === 1 ? "Incident: " : "Incidents: ") + smp.map(function (s) {
      var u = safe(s.url);
      return s.date + " " + s.title + (known(s.victim) ? " (victim: " + known(s.victim) + ")" : "") + (u ? " <" + u + ">" : "");
    }).join("; ") + ".");
    else parts.push("No recorded incident names this CVE (most incident reports do not name CVEs, so this is not evidence it is unexploited).");
    if (t.length) parts.push("Its type of vulnerability has a history of exploitation: " + t.join(" "));
    parts.push("Source: AEGIS ThreatWatch incident history" + (asOf ? ", " + asOf : "") + ". A recorded association shows how this vulnerability or its type has been used; it is not proof of compromise in your environment.");
    return parts.join(" ");
  }

  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { if (attrs[k] != null) { if (k === "text") e.textContent = attrs[k]; else if (k === "cls") e.className = attrs[k]; else e.setAttribute(k, attrs[k]); } });
    (kids || []).forEach(function (c) { if (c != null) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return e;
  }
  function host(u) { var m = typeof u === "string" && u.match(/^https:\/\/([^\/?#]+)/i); return m ? m[1].replace(/^www\./i, "") : ""; }
  // the incidents behind the count, as listed in the public enrichment (restricted datasets are counted, never listed)
  function known(v) { return typeof v === "string" && v.trim() && !/^(not available|unknown|n\/?a|none|unspecified|undisclosed|-)$/i.test(v.trim()) ? v.trim() : null; }
  function listed(a, k) { return ((a.history || {}).samples || []).slice(0, k || 3); }
  function safe(u) { return typeof u === "string" && /^https:\/\/[^\s"'<>]+$/.test(u) ? u : null; }

  // opts: {onCve(cve) for in-page navigation of precedent CVEs, examples: max incidents listed}
  function render(a, opts) {
    opts = opts || {};
    var sec = el("section", { cls: "card prec prec-" + a.level, "aria-labelledby": "prec-h" });
    sec.appendChild(el("h3", { id: "prec-h", text: "Why remediate: attack precedent" }));
    sec.appendChild(el("p", { cls: "prec-verdict" }, [el("span", { cls: "prec-chip", text: a.label })]));
    var grid = el("div", { cls: "prec-grid" });
    var c = cveLines(a), t = typeLines(a);
    var left = el("div", null, [el("h4", { text: "This CVE" })]);
    if (c.length) {
      left.appendChild(el("ul", { cls: "plain" }, c.map(function (s) { return el("li", { text: s }); })));
      var smp = listed(a, opts.examples || 3), hist = a.history || {};
      if (smp.length) {
        var total = hist.incidents || smp.length;
        left.appendChild(el("p", { cls: "prec-inc-h", text: total === 1 ? "The incident:" : (smp.length < total ? "Incidents (" + smp.length + " of " + total + " shown):" : "The incidents:") }));
        left.appendChild(el("ul", { cls: "plain prec-inc" }, smp.map(function (s) {
          var u = safe(s.url), src = host(u);
          var link = u ? el("a", { href: u, rel: "noopener noreferrer", target: "_blank", text: s.title, title: "Open the source report" + (src ? " on " + src : "") }) : el("span", { text: s.title });
          var who = [known(s.victim) ? "Victim: " + known(s.victim) : null, known(s.actor) ? "Actor: " + known(s.actor) : null].filter(Boolean).join(" · ");
          return el("li", null, [el("span", { text: s.date + " · " }), link,
            who ? el("span", { cls: "prec-who", text: " · " + who }) : null,
            el("span", { cls: "muted", text: " · " + [s.type, s.sector, s.status, src ? "source: " + src : (u ? null : "no public link")].filter(Boolean).join(" · ") })]);
        })));
      }
      if (hist.unlisted) left.appendChild(el("p", { cls: "muted", text: hist.unlisted + " of these incidents come from restricted research data: counted, not listed." }));
    } else {
      left.appendChild(el("p", { cls: "muted", text: "No recorded incident names this CVE. Most incident reports do not name CVEs, so this is not evidence it is unexploited." }));
    }
    var right = el("div", null, [el("h4", { text: "Its type of vulnerability" })]);
    if (t.length) {
      right.appendChild(el("p", { text: t[0] }));
      if (a.examples.length) right.appendChild(el("ul", { cls: "plain" }, a.examples.map(function (e) {
        var link = el("a", { href: "validate.html?cve=" + encodeURIComponent(e.cve), text: e.cve });
        if (opts.onCve) link.addEventListener("click", function (ev) { ev.preventDefault(); opts.onCve(e.cve); });
        return el("li", null, [link, " " + [e.label, e.incidents ? n(e.incidents, "incident") : null, e.ransomware ? "ransomware use" : null].filter(Boolean).join(" · ")]);
      })));
      if (a.weakness.topExploitedVendors && a.weakness.topExploitedVendors.length)
        right.appendChild(el("p", { cls: "muted", text: "Most exploited vendors for this type: " + top(a.weakness.topExploitedVendors, 4) + "." }));
    } else {
      right.appendChild(el("p", { cls: "muted", text: (a.info.cwes || []).length ? "No recorded exploitation of " + a.info.cwes.join(", ") + " in the AEGIS data." : "Weakness type (CWE) not yet published for this CVE." }));
    }
    grid.appendChild(left); grid.appendChild(right); sec.appendChild(grid);
    var btn = el("button", { type: "button", cls: "btn secondary", text: "Copy remediation justification" });
    var msg = el("span", { cls: "muted", "aria-live": "polite" });
    btn.addEventListener("click", function () {
      var txt = rationale(a, opts.asOf);
      var done = function () { msg.textContent = " Copied: paste it into the ticket or risk register."; };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(done, function () { msg.textContent = " " + txt; });
      else msg.textContent = " " + txt;
    });
    sec.appendChild(el("p", { cls: "prec-actions" }, [btn, msg]));
    sec.appendChild(el("p", { cls: "muted", text: "From the AEGIS incident history (VERIS Community Database, EuRepoC, CSIS, MITRE ATT&CK, ransomware leak-site monitors, cyber news and outlet feeds, restricted research data) and CISA KEV. A link means a source associated the CVE with the incident; it is not proof the CVE caused it." }));
    return sec;
  }

  window.TWPrecedent = { load: load, assess: assess, render: render, rationale: rationale };
})();
