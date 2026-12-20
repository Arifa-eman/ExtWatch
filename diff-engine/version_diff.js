const fs = require('fs');
const path = require('path');

const v1Dir = path.resolve(__dirname, '..', process.argv[2] || 'test-extensions/version-demo-v1');
const v2Dir = path.resolve(__dirname, '..', process.argv[3] || 'test-extensions/version-demo-v2');
const v1LogPath = path.resolve(__dirname, '..', process.argv[4] || 'traffic_v1.json');
const v2LogPath = path.resolve(__dirname, '..', process.argv[5] || 'traffic_v2.json');

const v1Manifest = JSON.parse(fs.readFileSync(path.join(v1Dir, 'manifest.json'), 'utf8'));
const v2Manifest = JSON.parse(fs.readFileSync(path.join(v2Dir, 'manifest.json'), 'utf8'));
const v1Traffic = JSON.parse(fs.readFileSync(v1LogPath, 'utf8'));
const v2Traffic = JSON.parse(fs.readFileSync(v2LogPath, 'utf8'));

const normalizePerms = (m) => JSON.stringify({
  permissions: [...(m.permissions || [])].sort(),
  host_permissions: [...(m.host_permissions || [])].sort()
});
const permissionsUnchanged = normalizePerms(v1Manifest) === normalizePerms(v2Manifest);

const v1Domains = new Set(v1Traffic.requests.map((r) => r.domain));
const v2Domains = new Set(v2Traffic.requests.map((r) => r.domain));
const newDomains = [...v2Domains].filter((d) => !v1Domains.has(d));

const alerts = [];
if (permissionsUnchanged && newDomains.length > 0) {
  alerts.push({
    severity: 'CRITICAL',
    type: 'SILENT_UPDATE_BEHAVIOR_DRIFT',
    version_transition: `${v1Manifest.version} -> ${v2Manifest.version}`,
    permissions_changed: false,
    new_endpoints: newDomains,
    evidence: `Extension updated from v${v1Manifest.version} to v${v2Manifest.version} with identical manifest permissions (no Chrome warning prompt), but started contacting ${newDomains.length} new domain(s): ${newDomains.join(', ')}`
  });
}

const report = {
  extension_name: v2Manifest.name,
  baseline_version: v1Manifest.version,
  target_version: v2Manifest.version,
  permissions_unchanged: permissionsUnchanged,
  v1_contacted_domains: [...v1Domains],
  v2_contacted_domains: [...v2Domains],
  newly_introduced_domains: newDomains,
  verdict: alerts.length > 0 ? 'SUPPLY_CHAIN_DRIFT_DETECTED' : 'CONSISTENT',
  alerts
};

const outPath = path.resolve(__dirname, '../version_diff_report.json');
fs.writeFileSync(outPath, JSON.stringify(report, null, 2));
console.log(`[VersionDiff] v${v1Manifest.version} -> v${v2Manifest.version} | Permissions Unchanged: ${permissionsUnchanged} | Verdict: ${report.verdict}`);