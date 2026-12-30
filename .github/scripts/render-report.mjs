import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const HTML_ESCAPE_MAP = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#x27;",
};

function requireEnv(name) {
  const value = process.env[name];
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`Missing or empty required environment variable: ${name}`);
  }
  return value.trim();
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (char) => HTML_ESCAPE_MAP[char]);
}

async function main() {
  const verifyResult = requireEnv("VERIFY_RESULT");
  const verifiedAt = requireEnv("VERIFIED_AT");
  const commitSha = requireEnv("COMMIT_SHA");
  const repository = requireEnv("REPOSITORY");
  const runId = requireEnv("RUN_ID");

  const outputText = await readFile(
    path.join("artifact", "verify-output.txt"),
    "utf8",
  );
  const config = JSON.parse(await readFile("trust-root.json", "utf8"));

  const liveTarget = config.trustBaseUrl.trim();
  const rootDid = config.didId.trim();
  const pgpFingerprint = config.pgpPrimaryFingerprint.trim();

  const passed = verifyResult === "success";
  const statusLabel = passed ? "Passed" : "Failed";
  const statusClass = passed ? "status-pass" : "status-fail";

  const repoUrl = `https://github.com/${repository}`;
  const commitUrl = `https://github.com/${repository}/commit/${commitSha}`;
  const runUrl = `https://github.com/${repository}/actions/runs/${runId}`;

  const document = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>KinKeep Trust Root — Verification Report</title>
  <style>
    :root { color-scheme: light dark; }
    body { font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; max-width: 960px; margin: 2rem auto; padding: 0 1rem; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; border-bottom: 1px solid #cbd5e1; padding-bottom: 1rem; margin-bottom: 1.5rem; }
    h1 { margin: 0; font-size: 1.5rem; }
    .overview { margin: 0 0 1.5rem; }
    .badge { font-weight: 700; padding: 0.25rem 0.75rem; border-radius: 999px; font-size: 0.9rem; }
    .status-pass { background: #dcfce7; color: #166534; }
    .status-fail { background: #fee2e2; color: #991b1b; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 1.5rem; }
    th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { width: 220px; font-weight: 600; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9em; word-break: break-all; }
    pre { background: #0f172a; color: #f8fafc; padding: 1rem; border-radius: 0.5rem; overflow-x: auto; font-size: 0.875rem; line-height: 1.45; }
  </style>
</head>
<body>
  <header>
    <h1>KinKeep Trust Root — Verification Report</h1>
    <span class="badge ${statusClass}">${escapeHtml(statusLabel)}</span>
  </header>
  <p class="overview">Automated verification report checking KinKeep's live apex trust root against its offline-signed mirror. Inspect the mirrored custody artifacts, README, and standalone <code>verify.sh</code> script in <a href="${escapeHtml(repoUrl)}"><code>${escapeHtml(repository)}</code></a>.</p>
  <table>
    <tbody>
      <tr><th>Status</th><td>${escapeHtml(statusLabel)} (<code>${escapeHtml(verifyResult)}</code>)</td></tr>
      <tr><th>Verified At (UTC)</th><td><code>${escapeHtml(verifiedAt)}</code></td></tr>
      <tr><th>Repository</th><td><a href="${escapeHtml(repoUrl)}"><code>${escapeHtml(repository)}</code></a></td></tr>
      <tr><th>Commit SHA</th><td><a href="${escapeHtml(commitUrl)}"><code>${escapeHtml(commitSha)}</code></a></td></tr>
      <tr><th>Workflow Run</th><td><a href="${escapeHtml(runUrl)}"><code>${escapeHtml(runId)}</code></a></td></tr>
      <tr><th>Live Target</th><td><a href="${escapeHtml(liveTarget)}"><code>${escapeHtml(liveTarget)}</code></a></td></tr>
      <tr><th>Root DID</th><td><code>${escapeHtml(rootDid)}</code></td></tr>
      <tr><th>PGP Primary Fingerprint</th><td><code>${escapeHtml(pgpFingerprint)}</code></td></tr>
    </tbody>
  </table>
  <h2>Verification Output</h2>
  <pre><code>${escapeHtml(outputText)}</code></pre>
</body>
</html>
`;

  await mkdir("site", { recursive: true });
  await writeFile(path.join("site", "index.html"), document, "utf8");
}

await main();
