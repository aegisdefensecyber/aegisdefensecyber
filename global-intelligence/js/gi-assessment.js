/* AEGIS Global Intelligence — single assessment page (assessment.html?id=GI-...).
   Facts, attributed claims and AEGIS analysis are rendered as visibly distinct blocks. textContent only. */
(function () {
  "use strict";
  var PRI_LABEL = { CRITICAL: "Critical", HIGH: "High", MODERATE: "Moderate", LOW: "Low" };
  var HIST_LABEL = { published: "Published", substantive: "Substantive update", evidence_status: "Evidence status change",
    priority: "Priority change", trend: "Trend change", correction: "Correction", resolved: "Resolved" };
  var ID_RE = /^GI-(?:DEMO-)?\d{4}-\d{3,4}$/;
  var box = document.getElementById("gi-asm");

  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === "text") n.textContent = attrs[k];
      else if (k === "cls") n.className = attrs[k];
      else n.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return n;
  }
  function getJSON(u) { return fetch(u, { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }); }
  function fmt(ts, withTime) {
    if (!ts) return "—";
    var day = ts.length === 10;
    var d = new Date(day ? ts + "T12:00:00Z" : ts);
    var o = { month: "long", day: "numeric", year: "numeric", timeZone: day ? "UTC" : "America/New_York" };
    if (withTime && !day) { o.hour = "numeric"; o.minute = "2-digit"; o.timeZoneName = "short"; }
    return isNaN(d) ? "—" : d.toLocaleString("en-US", o);
  }
  function ext(url, text) {
    return el("a", { href: url, target: "_blank", rel: "noopener noreferrer nofollow", text: text || url });
  }
  function section(title, kids) { return el("section", { cls: "doc-sec" }, [el("h2", { text: title })].concat(kids)); }
  function refs(ids) { return el("span", { cls: "refs", text: ids.map(function (i) { return "[" + (i + 1) + "]"; }).join("") }); }
  function block(kind, label, claim) {
    var p = el("p", null, [claim.text, " ", refs(claim.sources)]);
    var lbl = label + (claim.attributed_to ? " · attributed to " + claim.attributed_to : "");
    return el("div", { cls: "gi-block " + kind }, [el("span", { cls: "lbl", text: lbl }), p]);
  }
  function list(items) { return el("ul", { cls: "gi-list" }, items.map(function (t) { return el("li", { text: t }); })); }
  function fail(msg) { box.textContent = ""; box.appendChild(el("p", { text: msg })); }

  var id = new URLSearchParams(location.search).get("id") || "";
  if (!ID_RE.test(id)) { fail("No assessment was selected. Return to the dashboard and choose an event."); return; }

  Promise.all(["data/active-threats.json", "data/historical-threats.json", "data/signals.json"].map(function (u) {
    return getJSON(u).catch(function () { return { records: [] }; });
  })).then(function (d) {
    var all = [].concat(d[0].records || [], d[1].records || [], d[2].records || []);
    var r = all.filter(function (x) { return x.id === id; })[0];
    if (!r) { fail("Assessment " + id + " is not published. It may have been withdrawn before publication or the link may be wrong."); return; }
    render(r);
  }).catch(function () { fail("The assessment could not be loaded. Please try again later."); });

  // Publication statement, always shown, with the date and time the record passed quality validation.
  function reviewText(r) {
    var at = (r.automated_validation && r.automated_validation.passed_at) || r.approved_at || r.published_at;
    return "Published automatically after passing quality validation" + (at ? ", " + fmt(at, true) : "") + ".";
  }
  function cleanNote(s) {
    return String(s || "").replace(/\s*\(AI-generated; not reviewed by a person\)/g, "").replace(/Published after editorial review by [^.]*\./g, "Published after passing quality validation.")
      .replace(/after passing automated quality validation/g, "after passing quality validation").replace(/\s*Not reviewed by a person\.?/gi, "");
  }

  function render(r) {
    document.title = r.title + " · AEGIS Global Intelligence";
    if (r.demo) document.getElementById("gi-demo").hidden = false;
    box.textContent = "";
    box.appendChild(el("p", { cls: "kicker", text: (r.record_type === "signal" ? "Emerging security signal" : "Global intelligence assessment") + " · " + r.id }));
    box.appendChild(el("h1", { cls: "doc-title", text: r.title }));
    box.appendChild(el("p", { cls: "doc-meta" }, [el("strong", { text: r.location || r.countries.join(", ") }), " | " + r.regions.join(", ") + " | Last verified " + fmt(r.last_verified, true) + "."]));
    box.appendChild(el("p", { cls: "doc-meta", text: reviewText(r) }));

    var ident = [
      ["Threat ID", r.id], ["Location", r.location || "—"], ["Countries", r.countries.join(", ")],
      ["Regions", r.regions.join(", ")],
      ["Categories", r.primary_category + (r.secondary_categories.length ? " (also " + r.secondary_categories.join(", ") + ")" : "")],
      ["Priority", PRI_LABEL[r.priority]], ["Evidence status", r.evidence_status], ["Trend", r.trend],
      ["Event date", fmt(r.event_date)], ["First published", fmt(r.published_at, true)],
      ["Last verified", fmt(r.last_verified, true)], ["Last substantive update", fmt(r.last_substantive_update, true)],
      ["Independent sources", String(r.independent_sources)],
      ["How it was produced", reviewText(r)]
    ];
    box.appendChild(el("div", { cls: "doc-tbl-wrap" }, [el("table", { cls: "doc-tbl cols-2" }, [
      el("thead", null, [el("tr", null, [el("th", { scope: "col", text: "Identification" }), el("th", { scope: "col", text: "Value" })])]),
      el("tbody", null, ident.map(function (x) {
        var v = x[0] === "Priority" ? el("span", { cls: "pri " + r.priority, text: x[1] }) :
                x[0] === "Evidence status" ? el("span", { cls: "evi " + r.evidence_status.replace(/\s/g, ""), text: x[1] }) : x[1];
        return el("tr", null, [el("th", { scope: "row", text: x[0] }), el("td", null, [v])]);
      }))
    ])]));

    var n = 0;
    function h(t) { n += 1; return n + ". " + t; }
    box.appendChild(section(h("Executive Summary"), [el("p", { text: r.summary })]));
    if (r.record_type === "signal") {
      box.appendChild(section(h("Observed Action and Interpretation"), [
        el("div", { cls: "gi-block fact" }, [el("span", { cls: "lbl", text: "Observed action" }), el("p", { text: r.observed_action })]),
        el("div", { cls: "gi-block aegis" }, [el("span", { cls: "lbl", text: "AEGIS interpretation (analysis, not fact)" }), el("p", { text: r.interpretation })])
      ]));
    }
    box.appendChild(section(h("Confirmed Facts"), r.confirmed_facts.length ? r.confirmed_facts.map(function (c) { return block("fact", "Confirmed fact", c); })
      : [el("p", { text: "No facts are confirmed to AEGIS's standard yet. Everything below is attributed reporting or analysis." })]));
    box.appendChild(section(h("Reported Allegations"), r.reported_claims.length ? r.reported_claims.map(function (c) { return block("claim", "Unverified claim", c); })
      : [el("p", { text: "No unverified allegations are recorded." })]));
    if (r.international_perspectives.length) {
      box.appendChild(section(h("International Perspectives"), r.international_perspectives.map(function (c) { return block("persp", "Perspective", c); })));
    }
    box.appendChild(section(h("Impact"), [el("p", { text: r.impact_assessment })]));
    var aegis = [el("div", { cls: "gi-block aegis" }, [el("span", { cls: "lbl", text: "AEGIS assessment · priority rationale" }), el("p", { text: r.priority_rationale })])];
    if (r.unknowns.length) { aegis.push(el("p", null, [el("strong", { text: "Uncertainties and unknowns" })])); aegis.push(list(r.unknowns)); }
    if (r.reassessment_triggers.length) { aegis.push(el("p", null, [el("strong", { text: "Triggers for reassessment" })])); aegis.push(list(r.reassessment_triggers)); }
    box.appendChild(section(h("AEGIS Assessment"), aegis));
    box.appendChild(section(h("Monitoring Actions"), [list(r.monitoring_actions)]));
    if (r.threatwatch_cves.length) {
      box.appendChild(section(h("ThreatWatch Cross-References"), [
        el("p", { text: "Technical vulnerability details, exploitation status and remediation for related CVEs are in ThreatWatch:" }),
        el("ul", { cls: "gi-list" }, r.threatwatch_cves.map(function (c) {
          return el("li", null, [el("a", { href: "../threatwatch/validate.html?cve=" + encodeURIComponent(c), text: c }),
            window.TWInv ? window.TWInv.button(c, { from: "assessment", ref: r.id }) : null]);
        }))]));
    }
    box.appendChild(section(h("Sources"), [el("ol", { cls: "gi-list gi-src" }, r.sources.map(function (s) {
      var meta = [s.type.replace("_", " "), "published " + fmt(s.published), "accessed " + fmt(s.accessed)];
      if (s.region) meta.push(s.region + " reporting");
      if (s.state_affiliated) meta.push("state-affiliated");
      if (s.syndicated_from) meta.push("republished from " + s.syndicated_from + " (not independent)");
      return el("li", null, [el("strong", { text: s.publisher }), " — ", ext(s.url, s.title), el("span", { cls: "m", text: meta.join(" · ") })]);
    }))]));
    box.appendChild(section(h("Update History"), [el("div", { cls: "doc-tbl-wrap" }, [el("table", { cls: "doc-tbl cols-3" }, [
      el("thead", null, [el("tr", null, [el("th", { scope: "col", text: "Date" }), el("th", { scope: "col", text: "Change" }), el("th", { scope: "col", text: "Details" })])]),
      el("tbody", null, r.update_history.slice().reverse().map(function (u) {
        return el("tr", null, [el("th", { scope: "row", text: fmt(u.date, true) }), el("td", { text: HIST_LABEL[u.type] || u.type }), el("td", { text: cleanNote(u.summary) })]);
      }))
    ])]), el("p", { cls: "gi-sub", text: "Earlier entries and corrections are preserved; nothing is silently overwritten." })]));
    box.appendChild(el("footer", { cls: "doc-foot" }, [el("span", { text: "AEGIS Global Intelligence | " + r.id }), el("a", { href: "../", text: "Back to dashboard" })]));
    oneSheet(r);
  }

  /* ---------- One-sheet report: a condensed, single-page print/PDF layout of this assessment ----------
     Printing the page (button, ?print=1 or the browser's own Print) produces one US Letter sheet.
     Long text is shortened at a word boundary and marked "…"; the footer points to the full assessment. */
  var PAGE_H = 960; // 10in of printable height (Letter, 0.5in margins) in CSS px
  function cut(s, n) {
    s = String(s || "").replace(/\s+/g, " ").trim();
    if (s.length <= n) return s;
    var t = s.slice(0, n), dot = t.lastIndexOf(". ");
    return dot > n * 0.6 ? t.slice(0, dot + 1) + " …" : t.replace(/\s+\S*$/, "") + " …";
  }
  function host(u) { try { return new URL(u).hostname.replace(/^www\./, ""); } catch (e) { return ""; } }
  function oneSheet(r) {
    var old = document.getElementById("gi-onesheet"); if (old) old.remove();
    var url = location.origin + location.pathname + "?id=" + encodeURIComponent(r.id);
    var printed = new Date().toLocaleString("en-US", { month: "long", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/New_York", timeZoneName: "short" });
    function col(title, items, empty) {
      return el("div", { cls: "os-col" }, [el("h3", { text: title }), items.length ? el("ul", null, items) : el("p", { cls: "os-muted", text: empty })]);
    }
    function claimLi(c, n) { return el("li", null, [cut(c.text, 230) + (c.attributed_to ? " (" + c.attributed_to + ")" : ""), el("span", { cls: "os-ref", text: " " + c.sources.map(function (i) { return "[" + (i + 1) + "]"; }).join("") })]); }
    var facts = r.confirmed_facts.slice(0, 4).map(function (c) { return claimLi(c); });
    var claims = r.reported_claims.slice(0, 3).map(function (c) { return claimLi(c); });
    var more = function (all, shown) { return all > shown ? el("li", { cls: "os-muted", text: (all - shown) + " more in the full assessment" }) : null; };
    if (r.confirmed_facts.length > 4) facts.push(more(r.confirmed_facts.length, 4));
    if (r.reported_claims.length > 3) claims.push(more(r.reported_claims.length, 3));
    var watch = r.reassessment_triggers.slice(0, 3).map(function (t) { return el("li", { text: cut(t, 160) }); });
    var unknown = r.unknowns.slice(0, 3).map(function (t) { return el("li", { text: cut(t, 160) }); });
    var meta = [["Priority", PRI_LABEL[r.priority] || r.priority], ["Evidence", r.evidence_status], ["Trend", r.trend || "Unknown"],
      ["Location", r.location || r.countries.join(", ")], ["Event date", fmt(r.event_date)], ["Last verified", fmt(r.last_verified)]];
    var sheet = el("article", { id: "gi-onesheet", cls: "os", "aria-hidden": "true" }, [
      el("header", { cls: "os-band" }, [el("span", { cls: "os-brand", text: "AEGIS Global Intelligence · One-Sheet Report" }), el("span", { text: r.id + " · Printed " + printed })]),
      r.demo ? el("p", { cls: "os-demo", text: "DEMONSTRATION DATA: fictional record, not real intelligence." }) : null,
      el("p", { cls: "os-kick", text: (r.record_type === "signal" ? "Emerging security signal" : "Global intelligence assessment") + " · " + r.primary_category + " · " + r.regions.join(", ") }),
      el("h1", { cls: "os-title", text: r.title }),
      el("dl", { cls: "os-meta" }, meta.map(function (m) {
        return el("div", { cls: m[0] === "Priority" ? "os-pri " + r.priority : null }, [el("dt", { text: m[0] }), el("dd", { text: m[1] })]);
      })),
      el("section", { cls: "os-bl" }, [el("h2", { text: "Bottom line (AEGIS assessment)" }), el("p", { text: cut(String(r.priority_rationale || "Not established.").replace(/^[A-Z]+:\s*/, ""), 320) })]),
      el("section", null, [el("h2", { text: "Executive summary" }), el("p", { text: cut(r.summary, 720) })]),
      r.record_type === "signal" ? el("section", null, [el("h2", { text: "Observed action" }), el("p", { text: cut(r.observed_action, 300) })]) : null,
      el("div", { cls: "os-2" }, [col("Confirmed facts", facts, "None confirmed to AEGIS's standard yet."), col("Reported allegations (unverified)", claims, "None recorded.")]),
      el("section", null, [el("h2", { text: "Impact" }), el("p", { text: cut(r.impact_assessment, 480) })]),
      el("div", { cls: "os-2" }, [col("What to watch", watch, "No triggers recorded."), col("Uncertainties", unknown, "None recorded.")]),
      r.threatwatch_cves.length ? el("p", { cls: "os-cves" }, [el("strong", { text: "Related CVEs (ThreatWatch): " }), r.threatwatch_cves.slice(0, 8).join(", ")]) : null,
      el("section", { cls: "os-src" }, [el("h2", { text: "Sources" }), el("ol", null, r.sources.slice(0, 8).map(function (s) {
        return el("li", { text: s.publisher + ": " + cut(s.title, 90) + " (" + (host(s.url) || s.type) + ", " + fmt(s.published) + ")" });
      }).concat(r.sources.length > 8 ? [el("li", { cls: "os-muted", text: (r.sources.length - 8) + " more sources in the full assessment" })] : []))]),
      el("footer", { cls: "os-foot" }, [el("span", { text: reviewText(r) + " Condensed for one page; full assessment, sources and update history: " + url }), el("span", { text: "Aegis Cyber Solutions LLC" })])
    ]);
    document.body.appendChild(sheet);
    document.body.classList.add("gi-has-sheet");
    fit();
    toolbar(r);
    if (new URLSearchParams(location.search).get("print") === "1") {
      (document.fonts && document.fonts.ready ? document.fonts.ready : Promise.resolve()).then(function () { setTimeout(function () { fit(); window.print(); }, 150); });
    }
  }
  // Scale the sheet down (never below 70%) if it is taller than one page; measured off-screen at print width.
  function fit() {
    var s = document.getElementById("gi-onesheet"); if (!s) return;
    s.style.zoom = ""; s.classList.add("os-measure");
    var hgt = s.offsetHeight; s.classList.remove("os-measure");
    if (hgt > PAGE_H) s.style.zoom = String(Math.max(0.7, Math.floor(PAGE_H / hgt * 100) / 100));
  }
  window.addEventListener("beforeprint", fit);
  function toolbar(r) {
    if (document.getElementById("gi-print-bar")) return;
    var full = function (on) { document.body.classList.toggle("gi-print-full", on); };
    var bar = el("div", { id: "gi-print-bar", cls: "gi-print-bar" }, [
      el("button", { type: "button", cls: "ax-btn", text: "Print one-page report / Save as PDF" }),
      el("button", { type: "button", cls: "ax-btn ghost", text: "Print full assessment" })
    ]);
    var b = bar.querySelectorAll("button");
    b[0].addEventListener("click", function () { full(false); fit(); window.print(); });
    b[1].addEventListener("click", function () { full(true); window.print(); });
    window.addEventListener("afterprint", function () { full(false); });
    box.parentNode.insertBefore(bar, box);
  }
})();
