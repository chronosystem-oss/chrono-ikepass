// Copy buttons on the pickup page. The page works without JavaScript; this only adds copying.
document.addEventListener("click", function (ev) {
  var b = ev.target.closest("button.copy");
  if (!b || !navigator.clipboard) return;
  navigator.clipboard.writeText(b.getAttribute("data-copy")).then(function () {
    var label = b.textContent;
    b.textContent = b.getAttribute("data-done");
    setTimeout(function () { b.textContent = label; }, 2000);
  });
});
