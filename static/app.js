/*
 * chrono-ikepass
 * app.js
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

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

// A notice (?notice=) is shown once: drop it from the address so a reload or a bookmark does
// not show it again. The page shows it without JavaScript too.
(function () {
  var url = new URL(window.location.href);
  if (!url.searchParams.has("notice") || !window.history.replaceState) return;
  url.searchParams.delete("notice");
  window.history.replaceState(window.history.state, "", url.pathname + url.search + url.hash);
})();
