/* Aegis ThreatWatch: validation verdicts shared by the validation playbook (validate.html) and the threat hunt
 * (map.html). No dependencies, no network.
 *
 * The playbook answers "is this vulnerability really present and reachable here?" and records one verdict per
 * asset. The hunt answers "has it been exploited here?" and reads those verdicts to decide where to look.
 * Verdicts stay in this browser (localStorage, key "aegis-verdicts:<CVE>"). They are never put in a URL and
 * never sent anywhere.
 */
(function () {
  "use strict";
  var CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
  var PREFIX = "aegis-verdicts:";
  var MAX = 200;
  // key, label, meaning, what to do next, chip class
  var VERDICTS = [
    ["confirmed", "Confirmed", "An affected build is installed, the prerequisites are present and the component is reachable.",
     "Remediate within the urgency window, then hunt for exploitation: being vulnerable is not evidence of compromise, but it is where to look.", "c-high"],
    ["not-affected", "Not affected", "The build is outside the affected range (or the distribution advisory says it is fixed), or a prerequisite is absent.",
     "Close the finding with the evidence (a false positive if a scanner raised it). No hunt needed for this asset.", "c-ok"],
    ["mitigated", "Mitigated", "Affected, but an approved mitigation is in effect and verified (feature disabled, access blocked, virtual patch).",
     "Keep tracking until the fixed build is installed. Hunt for exploitation that may predate the mitigation.", "c-mod"],
    ["inconclusive", "Inconclusive", "The evidence is not enough to decide (version unknown, configuration not readable, reachability unclear).",
     "Treat as possibly affected: collect the missing evidence, and hunt in parallel if the asset is exposed.", "c-unknown"]
  ];
  var HUNT_NEEDED = { confirmed: 1, mitigated: 1, inconclusive: 1 };

  function canon(c) { var u = String(c || "").trim().toUpperCase(); return CVE_RE.test(u) ? u : null; }
  function str(v, n) { return String(v == null ? "" : v).slice(0, n || 200); }
  function verdict(k) { for (var i = 0; i < VERDICTS.length; i++) if (VERDICTS[i][0] === k) return VERDICTS[i]; return null; }

  function list(cve) {
    var c = canon(cve);
    if (!c) return [];
    try {
      var v = JSON.parse(localStorage.getItem(PREFIX + c) || "[]");
      return Array.isArray(v) ? v.filter(function (x) { return x && verdict(x.verdict); }) : [];
    } catch (e) { return []; }
  }
  function write(c, arr) {
    try {
      if (arr.length) localStorage.setItem(PREFIX + c, JSON.stringify(arr.slice(-MAX)));
      else localStorage.removeItem(PREFIX + c);
      return true;
    } catch (e) { return false; }
  }
  /* Add or replace the record for an asset (matched case-insensitively). Returns false if storage is unavailable. */
  function save(cve, rec) {
    var c = canon(cve);
    if (!c || !rec || !verdict(rec.verdict) || !str(rec.asset).trim()) return false;
    var clean = {
      asset: str(rec.asset, 200).trim(), build: str(rec.build, 200).trim(), prereq: str(rec.prereq, 20), reach: str(rec.reach, 20),
      impact: str(rec.impact, 20), evidence: str(rec.evidence, 4000), verdict: rec.verdict, urgency: str(rec.urgency, 60),
      date: /^\d{4}-\d{2}-\d{2}$/.test(rec.date || "") ? rec.date : new Date().toISOString().slice(0, 10), updated: new Date().toISOString()
    };
    var arr = list(c).filter(function (x) { return x.asset.toLowerCase() !== clean.asset.toLowerCase(); });
    arr.push(clean);
    return write(c, arr);
  }
  function remove(cve, asset) {
    var c = canon(cve);
    if (!c) return false;
    return write(c, list(c).filter(function (x) { return x.asset.toLowerCase() !== String(asset || "").toLowerCase(); }));
  }

  /* Counts per verdict and what it means for the hunt. */
  function summary(cve) {
    var arr = list(cve), n = {};
    VERDICTS.forEach(function (v) { n[v[0]] = 0; });
    arr.forEach(function (x) { n[x.verdict]++; });
    var huntAssets = arr.filter(function (x) { return HUNT_NEEDED[x.verdict]; });
    var parts = VERDICTS.filter(function (v) { return n[v[0]]; }).map(function (v) { return n[v[0]] + " " + v[1].toLowerCase(); });
    return {
      total: arr.length, counts: n, records: arr, huntAssets: huntAssets, huntNeeded: huntAssets.length > 0,
      allClear: arr.length > 0 && !huntAssets.length,
      text: arr.length ? arr.length + " asset" + (arr.length === 1 ? "" : "s") + " validated: " + parts.join(", ") : "Not validated yet",
      cls: n.confirmed ? "c-high" : n.inconclusive ? "c-unknown" : n.mitigated ? "c-mod" : arr.length ? "c-ok" : ""
    };
  }

  function csv(cve) {
    var q = function (v) { v = String(v == null ? "" : v); return /[",\n\r]/.test(v) || /^[=+\-@]/.test(v) ? '"' + v.replace(/^([=+\-@])/, "'$1").replace(/"/g, '""') + '"' : v; };
    var rows = [["CVE", "Asset", "Observed build", "Prerequisites", "Reachability", "Business impact", "Verdict", "Urgency", "Date", "Evidence"]];
    list(cve).forEach(function (x) { rows.push([canon(cve), x.asset, x.build, x.prereq, x.reach, x.impact, verdict(x.verdict)[1], x.urgency, x.date, x.evidence]); });
    return rows.map(function (r) { return r.map(q).join(","); }).join("\r\n") + "\r\n";
  }

  window.TWVerdict = { VERDICTS: VERDICTS, HUNT_NEEDED: HUNT_NEEDED, verdict: verdict, list: list, save: save, remove: remove, summary: summary, csv: csv };
})();
