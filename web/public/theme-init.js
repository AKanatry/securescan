// Applies the stored theme before first paint (an external file, so the strict CSP `script-src 'self'` allows it).
(function () {
  try {
    var t = localStorage.getItem("ss-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) {}
})();
