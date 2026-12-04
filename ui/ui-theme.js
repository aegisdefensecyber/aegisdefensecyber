/* Applies the visitor's saved theme, density and sidebar choice before first paint (no inline script, CSP-safe). */
(function () {
  try {
    var d = document.documentElement, t = localStorage.getItem("aegis-ui-theme"), n = localStorage.getItem("aegis-ui-density");
    if (t === "light" || t === "dark") d.setAttribute("data-theme", t);
    if (n === "compact" || n === "comfortable") d.setAttribute("data-density", n);
    if (localStorage.getItem("aegis-ui-sidebar") === "collapsed" && window.innerWidth > 900) d.classList.add("ax-sidebar");
  } catch (e) { /* storage unavailable: defaults apply */ }
})();
