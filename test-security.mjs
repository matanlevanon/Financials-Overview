// Security headers through @mtn/worker-security (Files/Security_Baseline.md section 2). No network.
//
//   node test-security.mjs
//
import worker from "./worker.js";

const checks = [];
const T = (n, ok) => checks.push([n, ok]);
for (const path of ["/", "/logout", "/nowhere"]) {
  let res;
  try { res = await worker.fetch(new Request(`https://example.com${path}`), {}); }
  catch { res = null; }
  if (!res) { T(`${path} answers`, false); continue; }
  T(`${path} has HSTS`, res.headers.get("strict-transport-security") === "max-age=31536000; includeSubDomains");
  T(`${path} has nosniff`, res.headers.get("x-content-type-options") === "nosniff");
  if ((res.headers.get("content-type") || "").includes("text/html")) {
    T(`${path} HTML has frame-ancestors 'none'`, (res.headers.get("content-security-policy") || "").includes("frame-ancestors 'none'"));
  }
}
let bad = 0;
for (const [n, ok] of checks) { console.log(`${ok ? "ok  " : "FAIL"}  ${n}`); if (!ok) bad++; }
console.log(bad ? `\n${bad} of ${checks.length} FAILED` : `\nAll ${checks.length} security checks passed`);
process.exit(bad ? 1 : 0);
