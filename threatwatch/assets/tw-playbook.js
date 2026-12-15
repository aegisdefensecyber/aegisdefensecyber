/* Aegis ThreatWatch — validation playbook builder (browser only; nothing is sent anywhere).
 *
 * The playbook answers one question: is this vulnerability really present and reachable in the analyst's
 * environment? It removes false positives before anyone hunts or patches. Five steps:
 *   1 read the vendor advisory · 2 confirm the installed software · 3 check configuration and exposure ·
 *   4 record the verdict and set urgency · 5 verify remediation.
 * Whether the vulnerability was exploited is the threat hunt's question (map.html investigation): indicators
 * of exploitation from curated playbooks are handed to the hunt (model.huntIndicators), not shown as steps.
 *
 * Combines: Aegis-curated CVE playbooks, the product library (read-only version checks), open-source tool
 * steps (osquery, OpenVAS, Trivy, OSV-Scanner, Nmap, curl), public checks (Nuclei / Nmap NSE) and generic
 * fallbacks.
 */
(function () {
  "use strict";
  // key, title, what to verify (shown under the title), tools (shown as "Tools and evidence")
  var STAGES = [
    ["advisory", "1. Read the vendor advisory",
     "Identify the affected product and edition, the vulnerable and fixed builds, and prerequisites such as an enabled feature, a specific protocol or a role. For Linux packages, check the distribution's advisory and exact package release: vendors and distributions backport fixes, so the upstream version number alone can mislead.",
     "Vendor or distribution advisory. Trivy uses distribution-specific advisories for supported OS packages."],
    ["installed", "2. Confirm the installed software",
     "Collect the exact installed package, build or deployed image digest. For a dependency finding, confirm the version shipped in the deployed artifact, not the one in the repository.",
     "osquery or the native package manager for host inventory, OpenVAS Community Edition for a second vulnerability scan, Trivy for container images, OSV-Scanner for dependency lockfiles."],
    ["exposure", "3. Check configuration and exposure",
     "Verify that the affected component is running, the required feature is enabled and the service is reachable from the relevant network. For an internet-facing finding, identify whether the observed service is a proxy, load balancer or the affected backend.",
     "Nmap for port and service identification, curl for ordinary HTTP/TLS checks, and direct configuration or firewall review for prerequisites. Treat remotely detected versions as clues and verify the build on the asset."],
    ["verdict", "4. Record the verdict and set urgency",
     "Record the asset, CVE, observed build, applicable prerequisites, reachability, evidence and date, with a verdict: Confirmed, Not affected, Mitigated or Inconclusive. Set priority from business impact, exposure and known exploitation.",
     "CISA KEV is a public source for known exploitation in the wild. Whether exploitation happened in your environment comes from your own telemetry: that is the threat hunt."],
    ["verify", "5. Verify remediation",
     "Confirm the fixed build is running, or that the approved mitigation is in effect, then rerun the original check against the same asset. If a restart or redeploy was required, verify it happened before closing the finding.",
     "Reuse the same inventory and scan tools as steps 2 and 3, so the before-and-after evidence is comparable."]
  ];
  // curated playbook stages (data schema, scripts/tw/playbooks.py) -> playbook step. "detection" goes to the hunt.
  var CURATED = { inventory: "installed", configuration: "exposure", exposure: "exposure", mitigation: "verify", verification: "verify" };
  var PLATFORM = { linux: "Linux shell", windows: "PowerShell", macos: "macOS shell", kubernetes: "kubectl", container: "Docker",
    "appliance-cli": "Appliance CLI", "web-ui": "Admin UI", network: "From a scanning host", osquery: "osquery", scanner: "Vulnerability scanner",
    dependency: "Project directory" };

  function matchProduct(lib, vendor, product) {
    var key = vendor + ":" + product;
    for (var i = 0; i < lib.length; i++) {
      var ok = lib[i].cpe.some(function (c) {
        return c.slice(-1) === "*" ? key.indexOf(c.slice(0, -1)) === 0 : c === key;
      });
      if (ok) return lib[i];
    }
    return null;
  }

  function token(product) {
    var t = product.split(/[_\-]/).filter(function (x) { return x.length >= 3 && !/^(server|data|center|enterprise|platform|edition)$/.test(x); });
    return (t[0] || product).replace(/[^A-Za-z0-9.+]/g, "");
  }

  function genericChecks(a) {
    var t = token(a.product), part = a.part || (/(^|_)(linux|windows|os|ios|firmware|freebsd|macos)($|_)/.test(a.product) ? "o" : "a");
    if (part === "o") return [
      { platform: "linux", label: "Operating system release", cmd: "cat /etc/os-release; uname -r" },
      { platform: "windows", label: "Operating system build", cmd: "Get-ComputerInfo -Property OsName,OsVersion,OsBuildNumber" }];
    if (part === "h") return [
      { platform: "web-ui", label: "Device model and firmware", cmd: "Check the device's management interface or CLI ('show version' on most network devices) for model and firmware version." }];
    return [
      { platform: "linux", label: "Installed packages matching '" + t + "' (Debian/Ubuntu)", cmd: "dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null | grep -i '" + t + "'" },
      { platform: "linux", label: "Installed packages matching '" + t + "' (RHEL/SUSE)", cmd: "rpm -qa 2>/dev/null | grep -i '" + t + "'" },
      { platform: "windows", label: "Installed programs matching '" + t + "'", cmd: "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -match '" + t + "' | Select-Object DisplayName,DisplayVersion,Publisher" },
      { platform: "kubernetes", label: "Cluster images matching '" + t + "'", cmd: "kubectl get pods -A -o jsonpath='{..image}' | tr ' ' '\\n' | sort -u | grep -i '" + t + "'" }];
  }

  /* Build a playbook model for one CVE record. */
  function build(r, ctx) {
    var curated = (ctx.playbooks || {})[r.cve] || null;
    var lib = ctx.products || [];
    var groups = {}, order = [];
    (r.affected || []).forEach(function (a) {
      var p = matchProduct(lib, a.vendor, a.product);
      var key = p ? "lib:" + p.id : "gen:" + a.vendor + ":" + a.product;
      if (!groups[key]) { groups[key] = { product: p, vendor: a.vendor, name: p ? p.label : (a.vendor + " " + a.product).replace(/_/g, " "), ranges: [], part: a.part, sample: a }; order.push(key); }
      if (groups[key].ranges.indexOf(a.versions) < 0) groups[key].ranges.push(a.versions);
    });
    var steps = { advisory: [], installed: [], exposure: [], verdict: [], verify: [] }, huntIndicators = [];
    if (curated) curated.steps.forEach(function (s) {
      if (s.stage === "detection") { huntIndicators.push(Object.assign({ source: "curated" }, s)); return; }
      var to = CURATED[s.stage] || "exposure";
      steps[to].push(Object.assign({ source: "curated", origStage: s.stage }, s, { stage: to }));
    });

    var others = [];
    order.forEach(function (k) {
      var g = groups[k];
      if (!g.product && curated) { others.push(g); return; }  // curated playbook: no noisy generic searches
      var checks = g.product ? g.product.checks : genericChecks(g.sample);
      checks.forEach(function (c) {
        var st = c.platform === "network" ? "exposure" : "installed";
        steps[st].push({ stage: st, platform: c.platform, invasiveness: c.platform === "network" ? "safe-probe" : "passive",
          title: g.name + " — " + c.label, cmd: c.cmd, extract: c.extract || null, ranges: g.ranges, product: g.name,
          source: g.product ? "library" : "generic",
          positive: st === "installed" ? "Compare the version with the affected ranges: " + g.ranges.join(" | ") + ". For a distribution package, compare the full package release with the distribution advisory's fixed release." : "A service answers; note the version if shown, but treat it as a clue and confirm the build on the asset.",
          negative: st === "installed" ? "Not installed here (or under another name). Check other hosts, containers and images." : "No service on these ports from this vantage point." });
      });
      if (!g.product && steps.installed.length) steps.installed[steps.installed.length - 1].genericNote = true;
    });
    toolSteps(r, order.map(function (k) { return groups[k]; }).filter(function (g) { return !curated || g.product; }), steps);

    (r.detections || []).filter(function (d) { return d.reviewStatus !== "rejected"; }).forEach(function (d) {
      var cmd, intr = d.invasiveness === "intrusive";
      if (d.method === "nuclei") cmd = "nuclei -id " + r.cve + " -u {target}" + (intr ? "" : " -etags intrusive,dos,fuzz") + (d.outOfBand ? "" : " -ni") + " -rl 10 -jsonl -o " + r.cve + "-nuclei.jsonl";
      else if (d.method === "nmap-nse") cmd = "nmap -Pn -sV --script " + d.id + " {host}";
      else cmd = d.cmd || (d.url ? "See " + d.url : d.name || "");
      steps.exposure.push({ stage: "exposure", platform: d.method === "nuclei" || d.method === "nmap-nse" ? "network" : (d.platform || "network"),
        invasiveness: d.invasiveness || "safe-probe", title: "Remote vulnerability check: " + ({ nuclei: "Nuclei template", "nmap-nse": "Nmap NSE script" }[d.method] || "check") + " — " + (d.name || d.id || ""),
        cmd: cmd, url: d.url, source: d.method, reviewStatus: d.reviewStatus, outOfBand: d.outOfBand,
        positive: "A remote signal that the service may be vulnerable. It is a clue, not a verdict: confirm with the installed build (step 2) and the prerequisites before recording Confirmed.",
        negative: "No result does not prove the system is safe (checks can miss backports, non-default paths and WAF-filtered paths)." });
    });

    verifySteps(r, order.map(function (k) { return groups[k]; }), steps);

    return { cve: r.cve, record: r, curated: curated, steps: steps, others: others, huntIndicators: huntIndicators, groups: order.map(function (k) { return groups[k]; }) };
  }

  /* ---- open-source tool steps (osquery, OpenVAS, Trivy, OSV-Scanner, Nmap, curl) ---- */
  function sq(v) { return String(v).replace(/'/g, "''"); }   // SQL string literal
  function toolSteps(r, groups, steps) {
    var cve = r.cve, apps = [], os = false, names = [];
    groups.forEach(function (g) {
      // appliances (only CLI / admin UI / network checks in the product library) have no host package to query
      if (g.product && g.product.checks.length && g.product.checks.every(function (c) { return /^(appliance-cli|web-ui|network)$/.test(c.platform); })) return;
      var part = g.part || (/(^|[_-])(linux|windows|os|ios|firmware|freebsd|macos)($|[_-])/.test(g.sample.product) ? "o" : "a");
      if (part === "o") { if (!/[_-]os$|^(ios|ios_xe|nx-os)$/.test(g.sample.product) || /windows|linux|macos/.test(g.sample.product)) os = true; return; }
      if (part === "h") return;
      // match the product's words in order (nginx_app_protect_dos -> %nginx%app%protect%dos%): specific, but tolerant of - and _
      var t = String(g.sample.product).toLowerCase().split(/[_\-.]+/).filter(function (w) { return /^[a-z0-9+]{2,}$/.test(w); }).join("%");
      if (t && apps.indexOf(t) < 0 && apps.length < 8) { apps.push(t); names.push(g.name); }
    });
    function where(col) { return apps.map(function (t) { return "lower(" + col + ") LIKE '%" + sq(t) + "%'"; }).join(" OR "); }
    if (apps.length) {
      steps.installed.push({ stage: "installed", platform: "osquery", invasiveness: "passive", source: "tool", tool: "osquery",
        title: "Installed package release (osquery, Linux): " + names.join(", "),
        cmd: "osqueryi --json \"SELECT 'deb' AS type, name, version FROM deb_packages WHERE " + where("name") + " UNION ALL SELECT 'rpm', name, version || '-' || release FROM rpm_packages WHERE " + where("name") + ";\"",
        positive: "Record the exact package release. Compare it with the distribution advisory's fixed release (backports keep the upstream version number).",
        negative: "No matching package: check the name this distribution uses, or whether it was installed from source, a vendor installer or a container image." });
      steps.installed.push({ stage: "installed", platform: "osquery", invasiveness: "passive", source: "tool", tool: "osquery",
        title: "Installed program (osquery, Windows / macOS): " + names.join(", "),
        cmd: "osqueryi --json \"SELECT name, version, publisher FROM programs WHERE " + where("name") + ";\"   # Windows\nosqueryi --json \"SELECT name, bundle_short_version FROM apps WHERE " + where("name") + ";\"   # macOS",
        positive: "Compare the version with the fixed build in the advisory.", negative: "Not installed under these names on this host." });
    }
    if (os) steps.installed.push({ stage: "installed", platform: "osquery", invasiveness: "passive", source: "tool", tool: "osquery",
      title: "Operating system build and installed updates (osquery)",
      cmd: "osqueryi --json \"SELECT name, version, build FROM os_version;\"\nosqueryi --json \"SELECT hotfix_id, installed_on FROM patches ORDER BY installed_on DESC LIMIT 10;\"   # Windows",
      positive: "Compare the build (and, on Windows, the installed update) with the fixed build in the advisory.", negative: "Build not reported: read it from the OS directly (step 2 native commands)." });
    steps.installed.push({ stage: "installed", platform: "scanner", invasiveness: "safe-probe", source: "tool", tool: "OpenVAS",
      title: "Second opinion: authenticated scan with OpenVAS Community Edition", cmd: "Run an authenticated (credentialed) scan of the asset in Greenbone OpenVAS Community Edition, then filter the results by " + cve + ".",
      positive: "Both scanners agree and the build matches the advisory: strong evidence for Confirmed.",
      negative: "The scanners disagree: rely on the installed build from the asset itself and record why." });
    if (apps.length) steps.installed.push({ stage: "installed", platform: "container", invasiveness: "passive", source: "tool", tool: "Trivy",
      title: "Container image: deployed digest and vulnerable package (Trivy)",
      cmd: "docker image inspect --format '{{index .RepoDigests 0}}' IMAGE   # the digest actually deployed\ntrivy image --scanners vuln --format json IMAGE@sha256:DIGEST | jq '.Results[].Vulnerabilities[]? | select(.VulnerabilityID==\"" + cve + "\") | {Target: .PkgName, InstalledVersion, FixedVersion, Status}'",
      positive: "The deployed image contains the vulnerable package: record the digest, installed and fixed versions.",
      negative: "No match in this image. Scan the digest that is actually running (kubectl or docker), not a newer tag." });
    if (apps.length) steps.installed.push({ stage: "installed", platform: "dependency", invasiveness: "passive", source: "tool", tool: "OSV-Scanner",
      title: "Application dependency: version in the lockfile of the deployed release (OSV-Scanner)",
      cmd: "osv-scanner scan source --format json -r . | jq '.results[].packages[] | select(any(.vulnerabilities[]?; .id==\"" + cve + "\" or ((.aliases // []) | index(\"" + cve + "\")))) | .package'",
      positive: "The lockfile of the release that is deployed pins a vulnerable version: confirm the code path is used before recording Confirmed.",
      negative: "Not in this lockfile. Check the artifact that is actually deployed (it may come from another branch or build)." });
    steps.exposure.push({ stage: "exposure", platform: "network", invasiveness: "safe-probe", source: "tool", tool: "Nmap",
      title: "Which ports and services answer (Nmap service detection)", cmd: "nmap -Pn -sV --version-intensity 5 {host}",
      positive: "The affected service answers from this network. A version in the banner is a clue only: confirm the build on the asset (step 2).",
      negative: "Nothing answers from this vantage point. Repeat from where an attacker would be (internet, user network, partner VPN) before recording Not reachable." });
    steps.exposure.push({ stage: "exposure", platform: "network", invasiveness: "safe-probe", source: "tool", tool: "curl",
      title: "Is it the backend or a proxy / load balancer? (curl HTTP and TLS headers)",
      cmd: "curl -skv --max-time 10 -o /dev/null {target} 2>&1 | grep -iE '^< (server|via|x-powered-by|x-cache|x-served-by)|subject:|issuer:'",
      positive: "Headers name the affected product: check whether it is the backend itself or a proxy, CDN or load balancer in front of it.",
      negative: "Headers name another product (proxy, CDN, WAF): the finding may belong to the backend behind it, so check that asset directly." });
  }

  function verifySteps(r, groups, steps) {
    var kinds = { win: false, kernel: false, appliance: false, app: null };
    groups.forEach(function (g) {
      var pr = String(g.sample.product);
      if (/windows/.test(pr)) kinds.win = true;
      else if (/linux_kernel|^kernel$/.test(pr)) kinds.kernel = true;
      else if (g.product && g.product.checks.length && g.product.checks.every(function (c) { return /^(appliance-cli|web-ui|network)$/.test(c.platform); })) kinds.appliance = true;
      else if (g.part !== "h" && !kinds.app) kinds.app = token(pr);
    });
    steps.verify.push({ stage: "verify", platform: "linux", invasiveness: "passive", source: "generic",
      title: "Rerun the step 2 and step 3 checks on the same asset", cmd: "# Rerun the exact step 2 inventory and step 3 exposure commands against the same asset and keep both outputs.",
      positive: "The fixed build (or the mitigation) is reported, from the same check as before.", negative: "The old build is still reported, so the fix is not effective yet." });
    if (kinds.app) {
      var t = kinds.app, pat = "[" + t.charAt(0) + "]" + t.slice(1);
      steps.verify.push({ stage: "verify", platform: "linux", invasiveness: "passive", source: "generic",
        title: "Restart happened: process start time is after the patch (Linux)", cmd: "ps -eo pid,lstart,args | grep -i '" + pat + "'",
        positive: "Every process started after the update was installed.", negative: "A process started before the update is still running the old code: restart it, then recheck." });
      steps.verify.push({ stage: "verify", platform: "kubernetes", invasiveness: "passive", source: "generic",
        title: "Redeploy happened: running pods use the fixed image digest", cmd: "kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{\"\\t\"}{.status.containerStatuses[*].imageID}{\"\\n\"}{end}' | grep -i '" + t + "'",
        positive: "Every pod runs the fixed digest.", negative: "Some pods still run the old digest: roll them out again." });
    }
    if (kinds.kernel) steps.verify.push({ stage: "verify", platform: "linux", invasiveness: "passive", source: "generic",
      title: "Rebooted into the fixed kernel (Linux)", cmd: "uname -r; ls -1 /boot/vmlinuz-* 2>/dev/null | tail -3; [ -f /var/run/reboot-required ] && echo 'REBOOT REQUIRED'; command -v needs-restarting >/dev/null && needs-restarting -r",
      positive: "The running kernel (uname -r) is the fixed one and no reboot is pending.", negative: "The fixed kernel is installed but not running: reboot, then recheck." });
    if (kinds.win || (!kinds.app && !kinds.kernel && !kinds.appliance)) steps.verify.push({ stage: "verify", platform: "windows", invasiveness: "passive", source: "generic",
      title: "Update installed and host restarted since (Windows)", cmd: "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,InstalledOn; (Get-CimInstance Win32_OperatingSystem).LastBootUpTime",
      positive: "The security update is installed and the last boot is after it.", negative: "No restart since the update: schedule one before closing the finding." });
    if (kinds.appliance) steps.verify.push({ stage: "verify", platform: "appliance-cli", invasiveness: "passive", source: "generic",
      title: "Running software version after the upgrade and reboot (appliance)", cmd: "Rerun the step 2 version command on every unit, including HA peers and standby members: a pair upgraded on one side only is still exposed.",
      positive: "Every unit reports the fixed release.", negative: "A unit still reports the old release (often the passive HA peer): upgrade it." });
  }

  function fill(cmd, target) {
    var t = (target || "").trim(), host = t.replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
    return cmd.replace(/\{target\}/g, t ? "'" + t + "'" : "TARGET").replace(/\{host\}/g, host || "HOST");
  }

  /* Verdict guide: [verdict, when, next]. From TWVerdict when loaded (tw-verdict.js). */
  function verdicts() {
    return (window.TWVerdict ? window.TWVerdict.VERDICTS : []).map(function (v) { return [v[1], v[2], v[3]]; });
  }

  /* ---------- exports ---------- */
  function md(models, opts) {
    var L = [], now = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    L.push("# Aegis ThreatWatch — validation playbook", "", "Generated " + now + (opts.tester ? " by " + opts.tester : "") + ". Run only against systems you own or are authorized to test.", "");
    models.forEach(function (m) {
      var r = m.record;
      L.push("## " + r.cve + (r.vendor ? " — " + r.vendor + " " + (r.product || "") : ""), "");
      if (m.curated) L.push("**Reviewed by " + m.curated.reviewedBy + " on " + m.curated.lastReviewed + ".** " + m.curated.summary, "");
      else L.push("_Generated from NVD data and the Aegis product library — not reviewed for this specific CVE. Read the vendor advisory for prerequisites._", "");
      if (m.curated && m.curated.conditions) { L.push("**Vulnerable when:**"); m.curated.conditions.forEach(function (c) { L.push("- " + c); }); L.push(""); }
      if (m.curated && m.curated.fixedVersions) {
        L.push("| Product | Affected | Fixed |", "|---|---|---|");
        m.curated.fixedVersions.forEach(function (f) { L.push("| " + f.product + " | " + (f.affected || "") + " | " + f.fixed + " |"); });
        L.push("");
      } else if (m.groups.length) {
        L.push("| Product | Affected versions (NVD) |", "|---|---|");
        m.groups.forEach(function (g) { L.push("| " + g.name + " | " + g.ranges.join("; ") + " |"); });
        L.push("");
      }
      if (m.others && m.others.length) L.push("Also listed by NVD (check with the vendor/distribution advisory): " + m.others.map(function (g) { return g.name + " (" + g.ranges.join("; ") + ")"; }).join(", ") + ".", "");
      STAGES.forEach(function (s) {
        var list = m.steps[s[0]];
        L.push("### " + s[1], "", "_What to verify:_ " + s[2], "", "_Tools and evidence:_ " + s[3], "");
        if (s[0] === "advisory") {
          var links = (r.vendorAdvisories || []).map(function (a) { return a.url; }).concat(((r.fixRefs || []).concat(r.vendorRefs || [])).map(function (x) { return x.url; })).filter(Boolean);
          links = links.filter(function (u, i) { return links.indexOf(u) === i; }).slice(0, 8);
          L.push(links.length ? "Advisories: " + links.join(" · ") : "No vendor advisory is recorded yet: check the vendor directly.", "",
            "- Affected product and edition: ____________", "- Vulnerable builds: ____________  Fixed build / package release: ____________", "- Prerequisites (feature, protocol, role): ____________", "");
          return;
        }
        if (s[0] === "verdict") {
          L.push("| Asset | Observed build | Prerequisites present | Reachability | Business impact | Verdict | Urgency | Date |", "|---|---|---|---|---|---|---|---|",
            "|  |  |  |  |  |  |  |  |", "", "Evidence: ____________________", "", "| Verdict | When | Next |", "|---|---|---|");
          verdicts().forEach(function (d) { L.push("| " + d.join(" | ") + " |"); });
          L.push("", "Known exploitation: " + (r.kev ? "CISA KEV, added " + (r.kev.dateAdded || "date unknown") : "not in CISA KEV") + ". Confirmed, Mitigated or Inconclusive: continue in the AEGIS Threat Hunt to check your own telemetry for exploitation.", "");
          return;
        }
        if (!list.length) { L.push("No step for this stage. Check the vendor advisory.", ""); return; }
        list.forEach(function (st) {
          L.push("- [ ] **" + st.title + "** (" + (PLATFORM[st.platform] || st.platform) + ", " + st.invasiveness + ")", "",
            "```" + (st.platform === "windows" ? "powershell" : "bash"), fill(st.cmd, opts.target), "```", "",
            "  - Positive: " + st.positive, "  - Negative: " + st.negative, "  - Result: ____________________", "");
        });
      });
      if (m.curated && m.curated.mitigations) { L.push("### Mitigations"); m.curated.mitigations.forEach(function (x) { L.push("- " + x); }); L.push(""); }
      if (m.huntIndicators && m.huntIndicators.length) {
        L.push("### Exploitation indicators (for the threat hunt)", "", "_These answer a different question (were we exploited?) and belong to the hunt, after the verdict._", "");
        m.huntIndicators.forEach(function (st) { L.push("- **" + st.title + "**", "", "```bash", fill(st.cmd, opts.target), "```", ""); });
      }
      L.push("Final verdict: ____________  Recorded by: ____________  Date: ____________", "");
      var srcs = (m.curated ? m.curated.sources : []).concat(["https://nvd.nist.gov/vuln/detail/" + r.cve]);
      L.push("Sources: " + srcs.filter(function (u, i) { return srcs.indexOf(u) === i; }).join(" · "), "");
    });
    return L.join("\n");
  }

  /* Read-only Linux check script: runs only passive Linux commands; evaluates versions. */
  function bash(models, opts) {
    var L = [], n = 0, stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    L.push("#!/usr/bin/env bash",
      "# Aegis ThreatWatch — read-only validation checks (" + models.map(function (m) { return m.cve; }).join(", ") + ")",
      "# Generated " + stamp + ". Runs ONLY local, read-only commands (version, package and config queries).",
      "# It makes no network connections and changes nothing. Run on hosts you are authorized to assess.",
      "# Some checks need sudo to read configuration. Output: aegis-validation-$(hostname)-<time>.txt",
      "set -u",
      "OUT=\"aegis-validation-$(hostname)-$(date +%Y%m%d%H%M%S).txt\"",
      "exec > >(tee \"$OUT\") 2>&1",
      "vle() { [ \"$1\" = \"$(printf '%s\\n%s\\n' \"$1\" \"$2\" | sort -V | head -n1)\" ]; }",
      "in_range() { # $1=version $2=spec e.g. '>= 1.9.5, < 1.30.7'  -> 0 match, 1 no, 2 cannot compare",
      "  local v=\"$1\" spec=\"$2\" p op val",
      "  [ \"$spec\" = \"all versions\" ] && return 0",
      "  IFS=',' read -ra P <<< \"$spec\"",
      "  for p in \"${P[@]}\"; do p=\"${p# }\"; op=\"${p%% *}\"; val=\"${p#* }\"",
      "    case \"$val\" in *[!0-9.]*) return 2;; esac",
      "    case \"$op\" in",
      "      '>=') vle \"$val\" \"$v\" || return 1;;  '>') { vle \"$val\" \"$v\" && [ \"$val\" != \"$v\" ]; } || return 1;;",
      "      '<=') vle \"$v\" \"$val\" || return 1;;  '<') { vle \"$v\" \"$val\" && [ \"$v\" != \"$val\" ]; } || return 1;;",
      "      '=') [ \"$v\" = \"$val\" ] || return 1;;  *) return 2;;",
      "    esac",
      "  done; return 0; }",
      "evaluate() { # $1=raw output $2=extract regex, rest=ranges",
      "  local raw=\"$1\" re=\"$2\"; shift 2; local v",
      "  v=$(printf '%s\\n' \"$raw\" | grep -oE \"$re\" | head -1 | grep -oE '[0-9]+(\\.[0-9]+)+' | head -1)",
      "  [ -z \"$v\" ] && { echo \"  -> version not detected; compare manually\"; return; }",
      "  local hit=0 manual=0 r; for r in \"$@\"; do in_range \"$v\" \"$r\"; case $? in 0) echo \"  -> $v IS IN AFFECTED RANGE: $r\"; hit=1;; 2) manual=1;; esac; done",
      "  [ $hit = 0 ] && echo \"  -> $v is not in the numeric affected ranges\"",
      "  [ $manual = 1 ] && echo \"  -> some ranges use non-numeric versions; compare manually\"",
      "  echo \"  NOTE: distribution packages may carry backported fixes; confirm with the distribution advisory.\"; }",
      "echo \"== Aegis ThreatWatch validation — host $(hostname) — $(date -u +%FT%TZ)\"",
      "");
    models.forEach(function (m) {
      L.push("echo; echo \"################ " + m.cve + " ################\"");
      ["installed", "exposure", "verify"].forEach(function (stage) {
        m.steps[stage].filter(function (s) { return s.platform === "linux" && s.invasiveness === "passive" && s.source !== "tool" && !/\{(host|target)\}/.test(s.cmd) && s.cmd.charAt(0) !== "#"; })
          .forEach(function (s) {
            n++;
            L.push("check_" + n + "() {", s.cmd, "}");
            L.push("echo; echo \"--- [" + stage + "] " + s.title.replace(/["$`\\]/g, "") + "\"");
            L.push("out_" + n + "=$(check_" + n + " 2>&1); printf '%s\\n' \"${out_" + n + ":-  (no output)}\"");
            if (s.extract && s.ranges && s.ranges.length) {
              L.push("evaluate \"$out_" + n + "\" '" + s.extract.replace(/'/g, "") + "' " + s.ranges.map(function (x) { return "'" + x.replace(/'/g, "") + "'"; }).join(" "));
            }
          });
      });
    });
    L.push("", "echo; echo \"Saved to $OUT. Review each section against the playbook's positive/negative guidance.\"");
    return L.join("\n") + "\n";
  }

  function ps1(models) {
    var L = [], any = false;
    L.push("# Aegis ThreatWatch - read-only validation checks (" + models.map(function (m) { return m.cve; }).join(", ") + ")",
      "# Runs only local, read-only queries. Run on hosts you are authorized to assess.",
      "$Out = \"aegis-validation-$env:COMPUTERNAME-$(Get-Date -Format yyyyMMddHHmmss).txt\"",
      "Start-Transcript -Path $Out | Out-Null");
    models.forEach(function (m) {
      L.push("Write-Host \"`n################ " + m.cve + " ################\"");
      ["installed", "exposure", "verify"].forEach(function (stage) {
        m.steps[stage].filter(function (s) { return s.platform === "windows" && s.invasiveness === "passive" && s.source !== "tool" && s.cmd.charAt(0) !== "#"; }).forEach(function (s) {
          any = true;
          L.push("Write-Host \"`n--- [" + stage + "] " + s.title.replace(/["`$]/g, "") + "\"", "try { " + s.cmd + " | Out-String | Write-Host } catch { Write-Host \"  (failed: $($_.Exception.Message))\" }");
        });
      });
      // Windows build evaluation: compare only against the fixed build for this host's own release line.
      var fixes = [];
      m.groups.forEach(function (g) {
        if (!g.product || g.product.id !== "windows") return;
        g.ranges.forEach(function (rg) { var mm = /^<\s*(10\.0\.\d+\.\d+)$/.exec(rg.trim()); if (mm && fixes.indexOf(mm[1]) < 0) fixes.push(mm[1]); });
      });
      if (fixes.length) {
        any = true;
        L.push("Write-Host \"`n--- [evaluate] Windows build vs fixed builds for " + m.cve + "\"",
          "$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'",
          "$cur = [version](\"10.0.$($cv.CurrentBuild).$($cv.UBR)\")",
          "$fx = @(@(" + fixes.map(function (f) { return "'" + f + "'"; }).join(",") + ") | ForEach-Object { [version]$_ } | Where-Object { $_.Build -eq $cur.Build } | Sort-Object)",
          "if ($fx.Count -eq 0) { Write-Host \"  -> build $cur : no fixed build listed for this release line; check the Microsoft Security Update Guide\" }",
          "elseif ($cur -lt $fx[0]) { Write-Host \"  -> build $cur IS BELOW fixed build $($fx[0]) : likely VULNERABLE (confirm in the Update Guide)\" }",
          "elseif ($cur -lt $fx[-1]) { Write-Host \"  -> build $cur is between fixed builds listed for different editions ($($fx -join ', ')); check which applies to this edition\" }",
          "else { Write-Host \"  -> build $cur is at or above the fixed build: patched for this CVE\" }");
      }
    });
    L.push("Stop-Transcript | Out-Null", "Write-Host \"Saved to $Out\"");
    return any ? L.join("\r\n") + "\r\n" : null;
  }

  window.TWPlaybook = { build: build, fill: fill, md: md, bash: bash, ps1: ps1, STAGES: STAGES, PLATFORM: PLATFORM, verdicts: verdicts };
})();
