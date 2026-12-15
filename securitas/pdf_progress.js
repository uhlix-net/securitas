/* Export to PDF with a progress popup. The server builds the whole PDF before it answers, so the first phase has no
   measurable progress (animated bar); the download itself shows real percent. Without this script the links still download. */
(function () {
  "use strict";
  var links = document.querySelectorAll("a.export[download]");
  if (!window.fetch || !window.Blob || !links.length) { return; }
  function el(tag, cls, text, parent) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text) { e.textContent = text; }
    if (parent) { parent.appendChild(e); }
    return e;
  }
  links.forEach(function (a) {
    a.addEventListener("click", function (ev) {
      if (ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.button) { return; }
      ev.preventDefault();
      var ctl = new AbortController(), url = a.getAttribute("href"), name = a.getAttribute("download") || "report.pdf";
      var back = el("div", "pdfpop", "", document.body), box = el("div", "pdfbox", "", back);
      box.setAttribute("role", "dialog"); box.setAttribute("aria-modal", "true"); box.setAttribute("aria-label", "Exporting to PDF");
      el("h3", "", "Exporting to PDF", box);
      var msg = el("p", "", "Building the report. Large reports can take a minute.", box);
      var bar = el("div", "pdfbar busy", "", box), fill = el("div", "pdffill", "", bar);
      bar.setAttribute("role", "progressbar");
      var cancel = el("button", "btn", "Cancel", box);
      cancel.type = "button";
      function close() { if (back.parentNode) { back.parentNode.removeChild(back); } }
      function fail(text) {
        msg.textContent = text; bar.className = "pdfbar err"; fill.style.width = "100%"; cancel.textContent = "Close";
      }
      cancel.addEventListener("click", function () { ctl.abort(); close(); });
      cancel.focus();
      fetch(url, {credentials: "same-origin", signal: ctl.signal}).then(function (r) {
        if (!r.ok) { throw new Error("The server answered " + r.status + "."); }
        var total = parseInt(r.headers.get("Content-Length") || "0", 10), got = 0, parts = [];
        msg.textContent = "Downloading...";
        bar.className = "pdfbar"; fill.style.width = "0%";
        if (!r.body || !r.body.getReader) { return r.blob(); }
        var rd = r.body.getReader();
        return (function pump() {
          return rd.read().then(function (s) {
            if (s.done) { return new Blob(parts, {type: "application/pdf"}); }
            parts.push(s.value); got += s.value.length;
            if (total) {
              var p = Math.min(100, Math.round(got * 100 / total));
              fill.style.width = p + "%"; bar.setAttribute("aria-valuenow", String(p)); msg.textContent = "Downloading... " + p + "%";
            }
            return pump();
          });
        })();
      }).then(function (blob) {
        var u = URL.createObjectURL(blob), d = el("a", "", "", document.body);
        d.href = u; d.download = name; d.style.display = "none"; d.click();
        setTimeout(function () { URL.revokeObjectURL(u); if (d.parentNode) { d.parentNode.removeChild(d); } }, 4000);
        fill.style.width = "100%"; msg.textContent = "Done.";
        setTimeout(close, 600);
      }).catch(function (e) {
        if (e && e.name === "AbortError") { return; }
        fail("The PDF could not be created. " + (e && e.message ? e.message : ""));
      });
    });
  });
})();
