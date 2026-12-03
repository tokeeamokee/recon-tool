(function () {
  const form = document.getElementById("sf");
  const input = document.getElementById("target");
  const btn = form.querySelector(".btn");
  const prog = document.getElementById("prog");
  const out = document.getElementById("out");

  function esc(s) {
    return String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  }

  function cls(s) {
    if (s === 200) return "s200";
    if (s === 301 || s === 302) return "s301";
    if (s === 403) return "s403";
    return "";
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = input.value.trim();
    if (!target) return;

    btn.disabled = true;
    out.innerHTML = "";
    prog.textContent = "Scanning… several minutes. Leave the tab open.";

    try {
      const r = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target })
      });
      const d = await r.json();
      if (!r.ok) { prog.textContent = d.error || "Failed"; btn.disabled = false; return; }

      prog.textContent = `Done — ${d.hits.length} findings, ${d.subdomains.length} subdomains, ${d.archived.length} archived URLs`;

      const open = d.hits.filter(h => h.status === 200);
      const redir = d.hits.filter(h => h.status === 301 || h.status === 302);
      const locked = d.hits.filter(h => h.status === 403);

      let html = "";

      if (open.length) {
        html += '<div class="sec"><h2>Open (' + open.length + ')</h2>';
        html += open.map(h =>
          '<div class="row"><span class="st ' + cls(h.status) + '">' + h.status + '</span>' +
          '<a class="pth" href="' + esc(d.target + h.path) + '" target="_blank">' + esc(h.path) + '</a>' +
          '<span class="sz">' + (h.size ? Math.round(h.size / 1024) + " KB" : "") + '</span></div>' +
          h.secrets.map(s => '<div class="sec-hit">⚑ ' + esc(s.name) + ': ' + esc(s.samples[0]) + '</div>').join("") +
          h.tips.map(t => '<div class="tip">→ ' + esc(t) + '</div>').join("")
        ).join("");
        html += "</div>";
      }

      if (redir.length) {
        html += '<div class="sec"><h2>Redirects (' + redir.length + ')</h2>';
        html += redir.map(h => '<div class="row"><span class="st ' + cls(h.status) + '">' + h.status + '</span><span class="pth">' + esc(h.path) + '</span></div>').join("");
        html += "</div>";
      }

      if (locked.length) {
        html += '<div class="sec"><h2>Locked (' + locked.length + ')</h2>';
        html += locked.map(h => '<div class="row"><span class="st ' + cls(h.status) + '">' + h.status + '</span><span class="pth">' + esc(h.path) + '</span></div>').join("");
        html += "</div>";
      }

      if (d.subdomains.length) {
        html += '<div class="sec"><h2>Subdomains (' + d.subdomains.length + ')</h2>';
        html += d.subdomains.map(s => '<div class="row"><span class="st ' + cls(s.status) + '">' + s.status + '</span><a class="pth" href="https://' + esc(s.host) + '" target="_blank">' + esc(s.host) + '</a></div>').join("");
        html += "</div>";
      }

      if (d.cms.length) {
        html += '<div class="sec"><h2>CMS</h2>';
        html += d.cms.map(c => '<div class="dork">' + esc(c) + '</div>').join("");
        html += "</div>";
      }

      if (d.archived.length) {
        html += '<div class="sec"><h2>Archived URLs (' + d.archived.length + ')</h2>';
        html += d.archived.map(u => '<div class="dork">' + esc(u) + '</div>').join("");
        html += "</div>";
      }

      const ents = Object.keys(d.entities);
      if (ents.length) {
        html += '<div class="sec"><h2>Entities</h2>';
        html += ents.map(k => '<div class="dork">' + esc(k) + ': ' + esc(d.entities[k].join(", ")) + '</div>').join("");
        html += "</div>";
      }

      html += '<div class="sec"><h2>Dorks</h2>';
      html += d.dorks.map(q => '<div class="dork">' + esc(q) + '</div>').join("");
      html += "</div>";

      html += '<div class="sec"><h2>Buckets</h2>';
      html += d.buckets.map(b => '<div class="dork">' + esc(b) + '</div>').join("");
      html += "</div>";

      out.innerHTML = html || '<div class="empty">Nothing found.</div>';
    } catch (err) {
      prog.textContent = "Network error";
    }

    btn.disabled = false;
  });
})();
