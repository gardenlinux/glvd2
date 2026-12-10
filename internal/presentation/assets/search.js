// Navigates to a CVE detail page from an entered identifier.
// CVE pages are static files at cves/{id}/index.html, so no index or lookup table is required.
(function () {
  "use strict";

  var form = document.querySelector(".cve-search");
  if (!form) {
    return;
  }

  var input = document.getElementById("cve-id");
  var error = document.getElementById("cve-search-error");
  var pattern = /^CVE-\d{4}-\d+$/;

  form.addEventListener("submit", function (event) {
    event.preventDefault();

    var value = input.value.trim().toUpperCase();
    if (/^\d{4}-\d+$/.test(value)) {
      value = "CVE-" + value;
    }

    if (!pattern.test(value)) {
      error.textContent = "Enter a CVE ID like CVE-2026-129448.";
      error.hidden = false;
      input.focus();
      return;
    }

    var base = (form.getAttribute("data-cve-base") || "cves").replace(/\/$/, "");
    var target = new URL(base + "/" + encodeURIComponent(value) + "/index.html", document.baseURI);

    // Only follow same-origin targets so a tampered base cannot navigate to a script URL or another site.
    if (target.origin !== window.location.origin) {
      error.textContent = "Search is unavailable on this page.";
      error.hidden = false;
      return;
    }

    error.hidden = true;
    window.location.assign(target.href);
  });
})();
