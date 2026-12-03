const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const config = require("./config.json");
const PATHS = require("./paths.json");
const SUBS = require("./subdomains.json");
const SECRETS = require("./secrets.js");
const app = express();

const REP_DIR = path.join(__dirname, "reports");
try {
  if (!fs.existsSync(REP_DIR)) fs.mkdirSync(REP_DIR, { recursive: true });
} catch {}

app.disable("x-powered-by");
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const INTERESTING = /\.(zip|tar|gz|sql|bak|env|json|yml|yaml|csv|log|txt|xml|conf|key|pem|p12|md)$/i;

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms + Math.random() * 110));
}

function normBase(input) {
  let b = String(input || "").trim();
  if (!b) return null;
  if (!/^https?:\/\//i.test(b)) b = "https://" + b;
  try {
    return new URL(b).origin;
  } catch {
    return null;
  }
}

async function fetchRaw(url) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), config.timeoutMs);
  try {
    const r = await fetch(url, {
      method: "GET",
      redirect: "manual",
      signal: ctrl.signal,
      headers: { "user-agent": "Mozilla/5.0 (compatible; ReconProbe/2.0)", accept: "*/*" }
    });
    clearTimeout(t);
    return r;
  } catch (e) {
    clearTimeout(t);
    return null;
  }
}

async function probe(base, p) {
  const r = await fetchRaw(base + p);
  if (!r) return { path: p, status: 0, size: 0, type: "", location: "", body: "" };

  let body = "";
  let size = 0;
  if (r.status === 200) {
    try {
      const buf = Buffer.from(await r.arrayBuffer());
      size = buf.length;
      body = buf.slice(0, config.maxDownloadBytes).toString("utf8");
    } catch {}
  }

  return {
    path: p,
    status: r.status,
    size,
    type: r.headers.get("content-type") || "",
    location: r.headers.get("location") || "",
    body
  };
}

function score(hit) {
  if (hit.status !== 200) return 0;
  let s = 10;
  if (INTERESTING.test(hit.path)) s += 35;
  if (/\.(env|sql|zip|tar|gz|bak|key|pem)$/i.test(hit.path)) s += 35;
  if (hit.size > 4096) s += 10;
  if (/password|secret|api_key|BEGIN.*PRIVATE/i.test(hit.body)) s += 30;
  return s;
}

function grepSecrets(text) {
  const found = [];
  for (const sig of SECRETS) {
    sig.re.lastIndex = 0;
    const m = text.match(sig.re);
    if (m) {
      const uniq = [...new Set(m)].slice(0, 4);
      found.push({ name: sig.name, samples: uniq.map(v => String(v).slice(0, 120)) });
    }
  }
  return found;
}

function attackMap(hit, secrets) {
  const tips = [];
  if (/\.env/i.test(hit.path)) tips.push("Config file — read for DB creds, then try them on staging or phpMyAdmin.");
  if (/\.sql|dump|backup/i.test(hit.path)) tips.push("Database dump — import locally, mine user tables and password hashes.");
  if (/\.git/i.test(hit.path)) tips.push("Git exposure — enumerate /.git/objects, rebuild source with a dumper.");
  if (/id_rsa|\.pem|\.key/i.test(hit.path)) tips.push("Private key — try SSH or decrypt captured traffic.");
  if (/admin|phpmyadmin|adminer/i.test(hit.path)) tips.push("Admin surface — attempt default creds, check for login brute force.");
  if (secrets.some(s => /AWS/.test(s.name))) tips.push("AWS keys present — try `aws s3 ls` with them.");
  if (secrets.some(s => /DB URL/.test(s.name))) tips.push("Connection string present — connect directly if reachable.");
  return tips;
}

async function sweepSubdomains(domain) {
  const root = domain.replace(/^www\./, "");
  const found = [];
  for (const s of SUBS) {
    const host = `${s}.${root}`;
    const r = await fetchRaw(`https://${host}/`);
    if (r && r.status > 0 && r.status < 500) {
      found.push({ host, status: r.status });
    }
    await sleep(config.delayMs);
  }
  return found;
}

async function wayback(domain) {
  try {
    const r = await fetchRaw(`http://web.archive.org/cdx/search/cdx?url=${domain}/*&output=json&fl=original&collapse=urlkey&limit=120`);
    if (!r || r.status !== 200) return [];
    const txt = await r.text();
    const rows = JSON.parse(txt);
    return rows.slice(1).map(x => x[0]).filter(Boolean);
  } catch {
    return [];
  }
}

function cmsCheck(hits) {
  const out = [];
  const joined = hits.map(h => h.path + " " + h.body.slice(0, 400)).join(" ");
  if (/wp-content|wp-includes|wordpress/i.test(joined)) out.push("WordPress detected — check /wp-json/wp/v2/users and plugin CVEs.");
  if (/joomla/i.test(joined)) out.push("Joomla detected — check administrator/components for known CVEs.");
  if (/drupal/i.test(joined)) out.push("Drupal detected — check CHANGELOG for version, match SA advisories.");
  if (/laravel|ignition/i.test(joined)) out.push("Laravel detected — check for ignition RCE if debug mode on.");
  return out;
}

function dorks(domain) {
  return ["pdf", "xlsx", "docx", "csv", "sql", "zip", "env", "bak", "log"].map(t => `site:${domain} filetype:${t}`);
}

function buckets(domain) {
  const stem = domain.replace(/^www\./, "").split(".")[0];
  return [
    `${stem}.s3.amazonaws.com`,
    `${stem}-backup.s3.amazonaws.com`,
    `${stem}-assets.s3.amazonaws.com`,
    `${stem}-static.s3.amazonaws.com`,
    `${stem}.blob.core.windows.net`,
    `storage.googleapis.com/${stem}`
  ];
}

app.get("/config.js", (req, res) => {
  res.type("application/javascript");
  res.send(`window.__R__ = ${JSON.stringify({ delay: config.delayMs })};`);
});

app.post("/api/scan", async (req, res) => {
  const base = normBase(req.body.target);
  if (!base) return res.status(400).json({ error: "Bad target" });

  const domain = new URL(base).hostname;
  const id = crypto.randomBytes(6).toString("hex");
  const hits = [];

  const baseline = await probe(base, "/" + crypto.randomBytes(5).toString("hex"));
  const baselineLen = baseline.body.length;

  for (const p of PATHS) {
    const hit = await probe(base, p);
    if (hit.status === 200 && Math.abs(hit.body.length - baselineLen) < 24 && !INTERESTING.test(p)) {
      await sleep(config.delayMs);
      continue;
    }
    hit.score = score(hit);
    hit.secrets = hit.body ? grepSecrets(hit.body) : [];
    hit.tips = attackMap(hit, hit.secrets);
    if (hit.status === 200 || hit.status === 301 || hit.status === 302 || hit.status === 403) hits.push(hit);
    await sleep(config.delayMs);
  }

  const subs = await sweepSubdomains(domain);
  const archived = await wayback(domain);
  const cms = cmsCheck(hits);

  const entities = {};
  for (const h of hits) {
    for (const s of h.secrets) {
      if (["Email", "Phone", "IBAN"].includes(s.name)) {
        entities[s.name] = [...new Set([...(entities[s.name] || []), ...s.samples])].slice(0, 30);
      }
    }
  }

  const report = {
    id,
    target: base,
    domain,
    started: new Date().toISOString(),
    finished: new Date().toISOString(),
    dorks: dorks(domain),
    buckets: buckets(domain),
    subdomains: subs,
    archived: archived.slice(0, 60),
    cms,
    entities,
    hits: hits.sort((a, b) => b.score - a.score)
  };

  try {
    fs.writeFileSync(path.join(REP_DIR, id + ".json"), JSON.stringify(report, null, 2));
  } catch {}

  res.json(report);
});

function guard(req, res, next) {
  if (req.query.k !== config.adminKey) return res.status(403).send("forbidden");
  next();
}

app.get("/report/:id", guard, (req, res) => {
  const f = path.join(REP_DIR, req.params.id + ".json");
  if (!fs.existsSync(f)) return res.status(404).send("not found");
  res.download(f);
});

const PORT = process.env.PORT || config.port;
app.listen(PORT, () => {
  console.log(`Recon tool v2 on :${PORT}`);
  console.log(`Reports: /report/<id>?k=${config.adminKey}`);
});
