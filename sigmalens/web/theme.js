(function () {
  var t = "auto";
  try { t = localStorage.getItem("sl_theme") || localStorage.getItem("ll_theme") || "auto"; } catch (e) {}
  if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
})();
