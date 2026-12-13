const fs = require('fs');
const path = require('path');

const MANIFEST_PATH = path.resolve(__dirname, '../test-extensions/malicious-demo/manifest.json');
const TRAFFIC_PATH = path.resolve(__dirname, '../traffic_log.json');
const REPORT_PATH = path.resolve(__dirname, '../diff_report.json');

const BAIT_PATTERNS = ['BAIT_TOKEN_9981', 'leaked_url', 'password', 'session_token'];

function isDomainAllowed(domain, hostPermissions = []) {
  if (hostPermissions.includes('<all_urls>')) return true;

  return hostPermissions.some((pattern) => {
    const match = pattern.match(/^[^:]+:\/\/([^/]+)/);
    if (!match) return false;
    const allowedHost = match[1];
    if (allowedHost === '*') return true;
    if (allowedHost.startsWith('*.')) {
      const baseDomain = allowedHost.slice(2);
      return domain === baseDomain || domain.endsWith('.' + baseDomain);
    }
    return domain === allowedHost;
  });
}

(function runDiff() {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  const traffic = JSON.parse(fs.readFileSync(TRAFFIC_PATH, 'utf8'));
  const declaredHosts = manifest.host_permissions || [];

  const findings = [];
  const seenAlerts = new Set();
  let riskScore = 0;

  for (const req of traffic.requests) {
    if (req.initiator_context !== 'background_service_worker') continue;

    // Rule 1: Undeclared Network Endpoint (deduplicated per domain)
    const endpointKey = `UNDECLARED:${req.domain}`;
    if (!isDomainAllowed(req.domain, declaredHosts) && !seenAlerts.has(endpointKey)) {
      seenAlerts.add(endpointKey);
      riskScore += 50;
      findings.push({
        severity: 'CRITICAL',
        type: 'UNDECLARED_ENDPOINT',
        domain: req.domain,
        context: req.initiator_context,
        evidence: `Extension contacted ${req.url}, which is not covered by host_permissions (${declaredHosts.join(', ') || 'none'})`
      });
    }

    // Rule 2: Bait Data Exfiltration in POST payload or URL (deduplicated per domain)
    const payloadBlob = `${req.url} ${req.post_data || ''}`;
    for (const bait of BAIT_PATTERNS) {
      const exfilKey = `EXFIL:${req.domain}:${bait}`;
      if (payloadBlob.includes(bait) && !seenAlerts.has(exfilKey)) {
        seenAlerts.add(exfilKey);
        riskScore += 35;
        findings.push({
          severity: 'CRITICAL',
          type: 'BAIT_DATA_EXFILTRATION',
          domain: req.domain,
          context: req.initiator_context,
          evidence: `Outbound ${req.method} payload contained sensitive/bait indicator: "${bait}"`
        });
        break;
      }
    }
  }

  riskScore = Math.min(riskScore, 100);
  const verdict = riskScore >= 70 ? 'HIGH_RISK' : riskScore >= 30 ? 'SUSPICIOUS' : 'CLEAN';

  const report = {
    extension_name: manifest.name,
    risk_score: riskScore,
    verdict: verdict,
    declared_host_permissions: declaredHosts,
    findings: findings
  };

  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
  console.log(`[DiffEngine] Analysis complete. Verdict: ${verdict} (Score: ${riskScore}/100)`);
})();