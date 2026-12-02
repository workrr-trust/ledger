// Find new public skills and add them as scan targets, so the directory keeps growing
// without anyone submitting. Pointers only: "owner/repo path" lines; nothing is copied.
//
//   node scripts/find-targets.mjs <out-file>
//
// Sources, in priority order (each new repo costs one tree read, capped per run):
//   1. skills.sh's public sitemap (robots.txt allows it): repos it lists that we don't
//      watch yet.
//   2. GitHub repository search: repos with an agent-skill topic or "skill" in the name,
//      pushed in the last SINCE_DAYS days, most starred first.
//   3. Repos we already watch that were pushed in the last SINCE_DAYS days: skill
//      folders added since they were first listed.
// Only notable repos are added: owned by a major vendor (VENDORS) or with at least
// MIN_STARS stars. Every folder holding a SKILL.md in such a repo becomes a target (the repo root is "."), skipping
// vendored trees. Lines already in scan-targets.txt (case-insensitive repo) are skipped.
// Writes new "owner/repo path" lines to <out-file>; prints a summary.
//
// State (STATE_IN/STATE_OUT, "repo<TAB>checked-at" per line, carried between runs as an
// artifact): a repo read before is read again only once it has been pushed since.
//
// Env: GH_TOKEN; MAX_TREES (default 150) repos to read, a third kept for watched repos;
// MAX_NEW (default 5000) targets to add; SINCE_DAYS (default 2) search window;
// PER_REPO (default 300) folders per repo; MIN_STARS (default 1000); STATE_IN, STATE_OUT.
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const out = process.argv[2];
if (!out) throw new Error("usage: find-targets.mjs <out-file>");
const TOKEN = process.env.GH_TOKEN;
if (!TOKEN) throw new Error("GH_TOKEN is not set");
const MAX_TREES = +(process.env.MAX_TREES || 150);
const MAX_NEW = +(process.env.MAX_NEW || 5000);
const SINCE_DAYS = +(process.env.SINCE_DAYS || 2);
const PER_REPO = +(process.env.PER_REPO || 300);
const MIN_STARS = +(process.env.MIN_STARS || 1000);
// Organizations whose public skills are listed whatever their star count.
const VENDORS = new Set([
  "anthropics", "openai", "microsoft", "azure", "azure-samples", "google", "google-gemini", "googleapis",
  "googlecloudplatform", "aws", "awslabs", "aws-samples", "vercel", "vercel-labs", "cloudflare", "github",
  "nvidia", "nvidia-ai-blueprints", "stripe", "supabase", "mongodb", "elastic", "hashicorp", "datadog",
  "getsentry", "figma", "shopify", "salesforce", "atlassian", "makenotion", "linear", "huggingface",
  "langchain-ai", "meta-llama", "facebook", "apple", "ibm", "oracle", "redhat", "docker", "kubernetes",
  "mistralai", "cohere-ai", "pinecone-io", "neondatabase", "prisma", "netlify", "twilio", "slackapi",
  "zapier", "kotlin", "jetbrains", "sourcegraph", "snyk", "trailofbits", "grafana", "posthog", "postmanlabs",
  "auth0", "okta", "paypal", "square", "airbnb", "uber", "spotify", "netflix", "intel", "amd", "databricks",
  "snowflakedb", "confluentinc", "redis", "temporalio", "dagger", "replicate", "modal-labs", "expo",
  "flutter", "dart-lang", "rust-lang", "golang", "python", "nodejs", "denoland", "oven-sh", "microsoftdocs",
]);
const notable = (m) => VENDORS.has(m.nameWithOwner.split("/")[0].toLowerCase()) || m.stargazerCount >= MIN_STARS;
const UA = "workrr-trust-ledger (+https://github.com/workrr-trust/ledger)";
const since = new Date(Date.now() - SINCE_DAYS * 86400e3).toISOString().slice(0, 10);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- repos read in earlier runs
const checked = new Map(); // repo lowercase -> ISO time
const STATE_IN = process.env.STATE_IN, STATE_OUT = process.env.STATE_OUT;
if (STATE_IN && existsSync(STATE_IN)) {
  for (const line of readFileSync(STATE_IN, "utf8").split("\n")) {
    const [k, t] = line.split("\t");
    if (k && t) checked.set(k, t);
  }
}

// --- what we watch already
const known = new Map(); // repo lowercase -> Set(path)
const excluded = new Set(); // "#! exclude owner/repo  reason" lines: never added
for (const line of readFileSync("scan-targets.txt", "utf8").split("\n")) {
  const x = /^#!\s*exclude\s+(\S+)/.exec(line);
  if (x) { excluded.add(x[1].toLowerCase()); continue; }
  const [repo, path] = line.replace(/#.*/, "").trim().split(/\s+/);
  if (!repo || !path) continue;
  const k = repo.toLowerCase();
  if (!known.has(k)) known.set(k, new Set());
  known.get(k).add(path);
}

// --- GitHub helpers
let calls = 0;
async function gh(path, init = {}) {
  for (let attempt = 0; attempt < 4; attempt++) {
    calls++;
    const r = await fetch(`https://api.github.com${path}`, {
      signal: AbortSignal.timeout(60e3),
      ...init,
      headers: { authorization: `Bearer ${TOKEN}`, accept: "application/vnd.github+json", "user-agent": UA, ...(init.headers || {}) },
    });
    if (r.status === 403 || r.status === 429) {
      const reset = +(r.headers.get("x-ratelimit-reset") || 0) * 1000;
      const wait = Math.min(Math.max(reset - Date.now(), 0) + 1000, 120e3) || 60e3;
      console.error(`rate limited (${r.status}) on ${path.slice(0, 80)}; waiting ${Math.round(wait / 1000)} s`);
      await sleep(wait);
      continue;
    }
    if (r.status >= 500) { await sleep(5000); continue; }
    return r;
  }
  return null;
}
async function graphql(query) {
  const r = await gh("/graphql", { method: "POST", body: JSON.stringify({ query }) });
  if (!r || !r.ok) return {};
  return (await r.json()).data || {};
}
// Metadata for many repos at once (50 per query); missing or private repos are dropped.
async function repoMeta(names) {
  const meta = new Map();
  for (let i = 0; i < names.length; i += 50) {
    const chunk = names.slice(i, i + 50);
    const q = chunk.map((n, j) => {
      const [o, r] = n.split("/");
      return `r${j}: repository(owner: ${JSON.stringify(o)}, name: ${JSON.stringify(r)}) { nameWithOwner isPrivate isFork isArchived stargazerCount pushedAt defaultBranchRef { name } }`;
    });
    const data = await graphql(`query { ${q.join("\n")} }`);
    chunk.forEach((n, j) => {
      const m = data[`r${j}`];
      if (m && !m.isPrivate && m.defaultBranchRef) meta.set(n.toLowerCase(), m);
    });
  }
  return meta;
}

// --- 1. skills.sh sitemap
async function skillsShRepos() {
  const get = async (u) => {
    const r = await fetch(u, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60e3) });
    return r.ok ? r.text() : "";
  };
  const locs = (xml) => [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  const index = await get("https://www.skills.sh/sitemap.xml");
  const repos = new Map(); // lowercase -> listed entries
  for (const sm of locs(index).filter((u) => /sitemap-skills-\d+\.xml$/.test(u))) {
    for (const u of locs(await get(sm))) {
      const parts = new URL(u).pathname.split("/").filter(Boolean);
      if (parts.length < 3) continue;
      const k = `${parts[0]}/${parts[1]}`.toLowerCase();
      repos.set(k, (repos.get(k) || 0) + 1);
    }
  }
  return repos;
}

// --- 2. GitHub repository search (30 requests/minute)
const SEARCHES = [
  "topic:agent-skills", "topic:claude-skills", "topic:claude-code-skills", "topic:anthropic-skills",
  "topic:agent-skill", "topic:claude-skill", "topic:codex-skills", "topic:skill-md", "topic:skills-sh",
  "skills in:name stars:>=1", "skill in:name claude", "skill in:name agent",
];
async function searchRepos() {
  const found = new Map(); // lowercase -> stars
  const queries = [
    ...SEARCHES.map((q) => `${q.replace(/ stars:>=\d+/, "")} stars:>=${MIN_STARS}`),
    ...[...VENDORS].map((o) => `org:${o} skill`), // vendor repos about skills, any stars
  ];
  console.error(`search: ${queries.length} queries`);
  for (const q of queries) {
    for (let page = 1; page <= 10; page++) {
      const r = await gh(`/search/repositories?q=${encodeURIComponent(`${q} pushed:>=${since} fork:false`)}&sort=stars&order=desc&per_page=100&page=${page}`);
      await sleep(2200);
      if (!r || !r.ok) break;
      const items = (await r.json()).items || [];
      for (const it of items) found.set(it.full_name.toLowerCase(), it.stargazers_count);
      if (items.length < 100) break;
    }
  }
  console.error(`search: done, ${found.size} repos`);
  return found;
}

// --- 3. watched repos pushed recently
async function pushedKnown() {
  const meta = await repoMeta([...known.keys()]);
  // Pushed since we last read it (or since the search window, if never read here).
  return [...meta.entries()].filter(([k, m]) => m.pushedAt > (checked.get(k) || since)).map(([k]) => k);
}

// --- skill folders in one repo
const SKIP = /(^|\/)(node_modules|vendor|\.git|dist|build|site-packages|__pycache__|\.venv|venv)(\/|$)/;
async function skillFolders(m) {
  const r = await gh(`/repos/${m.nameWithOwner}/git/trees/${encodeURIComponent(m.defaultBranchRef.name)}?recursive=1`);
  if (!r || !r.ok) return null;
  const t = await r.json();
  if (t.truncated) return ["."]; // too large to list: watch the whole repo
  const dirs = new Set();
  for (const e of t.tree || []) {
    if (e.type !== "blob" || !/(^|\/)SKILL\.md$/i.test(e.path)) continue;
    const dir = e.path.includes("/") ? e.path.slice(0, e.path.lastIndexOf("/")) : ".";
    if (SKIP.test(dir) || !/^[A-Za-z0-9._@+/-]{1,255}$/.test(dir) && dir !== ".") continue;
    dirs.add(dir);
  }
  return [...dirs].sort().slice(0, PER_REPO);
}

// --- run
const [sh, searched] = await Promise.all([
  skillsShRepos().catch((e) => (console.error(`skills.sh: ${e.message}`), new Map())),
  searchRepos().catch((e) => (console.error(`search: ${e.message}`), new Map())),
]);
const shNew = [...sh.keys()].filter((k) => !known.has(k) && !excluded.has(k));
const searchNew = [...searched.entries()].filter(([k]) => !known.has(k) && !sh.has(k) && !excluded.has(k)).sort((a, b) => b[1] - a[1]).map(([k]) => k);
const pushed = await pushedKnown().catch((e) => (console.error(`pushed: ${e.message}`), []));
console.log(`skills.sh: ${sh.size} repos listed, ${shNew.length} not watched yet`);
console.log(`GitHub search (pushed since ${since}): ${searched.size} repos, ${searchNew.length} not watched yet`);
console.log(`watched repos pushed since ${since}: ${pushed.length}`);
console.log(`listing only vendor repos (${VENDORS.size} orgs) or repos with ${MIN_STARS}+ stars`);

// New repos first (skills.sh, then search by stars); a third of the reads is kept for
// watched repos that changed. A new repo read before is skipped unless pushed since.
const seen = new Set();
const fresh = [...shNew.map((k) => [k, "skills.sh"]), ...searchNew.map((k) => [k, "search"])].filter(([k]) => !seen.has(k) && seen.add(k));
const freshMeta = await repoMeta(fresh.map(([k]) => k).slice(0, MAX_TREES * 20));
const freshDue = fresh.filter(([k]) => { const m = freshMeta.get(k); return m && !m.isFork && notable(m) && (!checked.has(k) || m.pushedAt > checked.get(k)); });
const pushedQ = pushed.filter((k) => !seen.has(k)).map((k) => [k, "pushed"]);
const forPushed = Math.min(pushedQ.length, Math.ceil(MAX_TREES / 3));
const order = [...freshDue.slice(0, MAX_TREES - forPushed), ...pushedQ.slice(0, forPushed)];
const queue = [...freshDue, ...pushedQ];
const meta = new Map([...freshMeta, ...(await repoMeta(pushedQ.slice(0, forPushed).map(([k]) => k)))]);
const lines = [];
const by = { "skills.sh": 0, search: 0, pushed: 0 };
let read = 0;
for (const [k, src] of order) {
  if (lines.length >= MAX_NEW) break;
  const m = meta.get(k);
  if (!m || m.isFork || !notable(m)) continue;
  const dirs = await skillFolders(m);
  read++;
  checked.set(k, new Date().toISOString());
  if (!dirs) continue;
  const have = known.get(k) || new Set();
  for (const d of dirs) {
    if (have.has(d) || lines.length >= MAX_NEW) continue;
    lines.push(`${m.nameWithOwner} ${d}`);
    by[src]++;
  }
}
writeFileSync(out, lines.length ? lines.join("\n") + "\n" : "");
if (STATE_OUT) writeFileSync(STATE_OUT, [...checked].map(([k, t]) => `${k}\t${t}`).join("\n") + "\n");
console.log(`read ${read} repo trees (${calls} API calls); ${lines.length} new targets: ${by["skills.sh"]} from skills.sh, ${by.search} from search, ${by.pushed} new folders in watched repos`);
const left = queue.length - order.length;
if (left > 0) console.log(`${left} repos left for the next run (MAX_TREES=${MAX_TREES})`);
