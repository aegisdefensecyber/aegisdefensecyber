/* Aegis ThreatWatch: shared "Investigate" action and investigation routing (no dependencies).
 *
 * Every CVE shown anywhere in AEGIS gets the same action: TWInv.button(cve, {from, ref}). It deep-links to
 * the existing Threat Map (threatwatch/map.html) in investigation mode with the CVE preselected:
 *   map.html?investigate=CVE-YYYY-NNNN&from=<origin>&ref=<record id>[&stage=1-9]
 * Only canonical CVE IDs are accepted; "from" must be one of ORIGINS and "ref" must match REF_RE, so a
 * crafted link cannot inject markup, scripts or arbitrary URLs. Nothing about the analyst's own findings
 * ever goes into a URL.
 */
(function () {
  "use strict";
  var CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
  var REF_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/;
  // origin key -> label and return path (relative to threatwatch/); {ref} and {cve} are filled in, URI-encoded.
  var ORIGINS = {
    brief: { label: "Daily Brief", path: "./", hash: true },
    monthly: { label: "Monthly Summary", path: "monthly.html", hash: true },
    validate: { label: "Vulnerability Validation", path: "validate.html?cve={cve}" },
    advisories: { label: "Advisory Explorer", path: "advisories.html?q={ref}" },
    alerts: { label: "Alerts", path: "alerts.html", hash: true },
    home: { label: "Global Intelligence", path: "../" },
    assessment: { label: "Global Intelligence assessment", path: "../global-intelligence/assessment.html?id={ref}" },
    map: { label: "Threat Map", path: "map.html" }
  };
  var script = document.currentScript;
  var base = script && script.src ? new URL("../", script.src) : new URL("./", location.href);   // .../threatwatch/

  function canon(c) { var u = String(c || "").trim().toUpperCase(); return CVE_RE.test(u) ? u : null; }
  function cleanRef(r) { r = String(r || "").trim(); return REF_RE.test(r) ? r : null; }
  function cleanFrom(f) { return Object.prototype.hasOwnProperty.call(ORIGINS, f) ? f : null; }
  function cleanStage(s) { s = parseInt(s, 10); return s >= 1 && s <= 9 ? s : null; }

  function mapUrl(cve, o) {
    o = o || {};
    var c = canon(cve);
    if (!c) return null;
    var p = new URLSearchParams();
    p.set("investigate", c);
    if (cleanFrom(o.from)) p.set("from", o.from);
    if (cleanRef(o.ref)) p.set("ref", o.ref);
    if (cleanStage(o.stage)) p.set("stage", String(cleanStage(o.stage)));
    return new URL("map.html?" + p.toString(), base).href;
  }

  function returnUrl(from, ref, cve) {
    var o = ORIGINS[cleanFrom(from)];
    if (!o) return null;
    var r = cleanRef(ref), c = canon(cve) || "";
    var path = o.path.replace("{cve}", encodeURIComponent(c)).replace("{ref}", encodeURIComponent(r || c));
    if (o.hash && r) path += "#" + encodeURIComponent(r);
    return new URL(path, base).href;
  }

  var ICON = "M11 4a7 7 0 1 0 4.2 12.6l4.6 4.6 1.4-1.4-4.6-4.6A7 7 0 0 0 11 4zm0 2a5 5 0 1 1 0 10 5 5 0 0 1 0-10z";
  function icon() {
    var NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg"), p = document.createElementNS(NS, "path");
    s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("width", "14"); s.setAttribute("height", "14"); s.setAttribute("aria-hidden", "true");
    p.setAttribute("d", ICON); p.setAttribute("fill", "currentColor"); s.appendChild(p);
    return s;
  }

  /* The shared action. opts: {from, ref, stage, compact}. Returns an <a> (or null for a malformed ID). */
  function button(cve, opts) {
    opts = opts || {};
    var c = canon(cve), href = c && mapUrl(c, opts);
    if (!href) return null;
    var a = document.createElement("a");
    a.className = "tw-inv" + (opts.compact ? " compact" : "");
    a.href = href;
    a.setAttribute("data-cve", c);
    a.setAttribute("aria-label", "Investigate " + c + " on the Threat Map");
    a.title = "Investigate " + c + " on the Threat Map";
    a.appendChild(icon());
    if (!opts.compact) a.appendChild(document.createTextNode("Investigate"));
    if (typeof opts.onclick === "function") a.addEventListener("click", function (e) { opts.onclick(e, c); });
    return a;
  }

  /* On pages opened from an investigation (…&inv=CVE&stage=N&from=…&ref=…), show a bar that returns to it. */
  function returnBar(host) {
    var p = new URLSearchParams(location.search), c = canon(p.get("inv"));
    if (!c) return null;
    var stage = cleanStage(p.get("stage")) || 3;
    var href = mapUrl(c, { from: p.get("from"), ref: p.get("ref"), stage: stage });
    var bar = document.createElement("div");
    bar.className = "tw-inv-return"; bar.setAttribute("role", "navigation"); bar.setAttribute("aria-label", "Investigation");
    var a = document.createElement("a"); a.href = href; a.textContent = "← Return to the investigation of " + c + " (stage " + stage + ")";
    bar.appendChild(a);
    var t = host || document.querySelector("main");
    if (t) t.insertBefore(bar, t.firstChild);
    return bar;
  }

  /* Parameters that a page linking onward from an investigation should carry (to come back to it). */
  function carry(cve, stage, from, ref) {
    var p = new URLSearchParams(), c = canon(cve);
    if (!c) return "";
    p.set("inv", c);
    if (cleanStage(stage)) p.set("stage", String(stage));
    if (cleanFrom(from)) p.set("from", from);
    if (cleanRef(ref)) p.set("ref", ref);
    return p.toString();
  }

  window.TWInv = { CVE_RE: CVE_RE, REF_RE: REF_RE, ORIGINS: ORIGINS, canon: canon, cleanRef: cleanRef, cleanFrom: cleanFrom,
                   cleanStage: cleanStage, mapUrl: mapUrl, returnUrl: returnUrl, button: button, returnBar: returnBar, carry: carry };
})();
