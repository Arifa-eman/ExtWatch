#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { isUrlAllowed } = require('./matchPattern');
const { findCanaries, looksEncoded } = require('./canary');
const { severityFor, overallScore, verdictFor } = require('./scoring');

const SHARED = path.resolve(__dirname, '..', 'shared');
const loadJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));

function extractDeclaredPatterns(manifest) {
  const isPattern = (s) =>
    typeof s === 'string' && (s === '<all_urls>' || /^(\*|https?|wss?|ftp|file):\/\//.test(s));

  const host = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : []; // MV3
  const legacy = (manifest.permissions || []).filter(isPattern);                          // MV2
  const content = (manifest.content_scripts || []).flatMap((c) => c.matches || []);
  return [...new Set([...host, ...legacy, ...content])];
}

function analyze({ manifest, traffic, tokens }) {
  const declared = extractDeclaredPatterns(manifest);
  const requests = (traffic.requests || []).filter(
    (r) => !/^(chrome-extension|chrome|data|blob):/.test(r.destination_url || '')
  );

  const findings = [];
  const domains = {};

  for (const req of requests) {
    const allowed = isUrlAllowed(req.destination_url, declared);
    const hits = findCanaries(req, tokens);
    const encoded = looksEncoded(req.post_payload);

    const d = (domains[req.destination_domain] ||= {
      domain: req.destination_domain, allowed, request_count: 0,
    });
    d.request_count++;

    const violations = [];
    if (!allowed) violations.push('UNDECLARED_DOMAIN');
    if (hits.length) violations.push('BAIT_LEAK');
    if (encoded) violations.push('ENCODED_PAYLOAD');
    if (!violations.length) continue;

    const reasons = [];
    if (!allowed) reasons.push('Domain not covered by manifest host_permissions');
    if (hits.length) {
      const list = [...new Set(hits.map((h) => `'${h.token}'`))].join(', ');
      const where = [...new Set(hits.map((h) => `${h.field}${h.via !== 'plain' ? ' (' + h.via + ')' : ''}`))].join(', ');
      reasons.push(`payload contains bait token ${list} in ${where}`);
    }
    if (encoded) reasons.push('POST body looks encoded/high-entropy');

    findings.push({
      request_id: req.request_id,
      severity: severityFor(violations),
      violation_type: violations.join('_AND_'),
      destination_url: req.destination_url,
      reason: reasons.join('; ') + '.',
      // additive fields (tell Member 3):
      violations,
      leaked_tokens: [...new Set(hits.map((h) => h.token))],
      post_payload: req.post_payload || null,
    });
  }

  const score = overallScore(findings);
  return {
    extension_name: traffic.extension_name,
    manifest_version: manifest.manifest_version,
    declared_host_permissions: declared,
    risk_score: score,
    verdict: verdictFor(score),
    summary: {
      total_requests: requests.length,
      allowed_requests: requests.length - findings.length,
      flagged_requests: findings.length,
    },
    findings,
    contacted_domains: Object.values(domains), // additive
  };
}

function main() {
  const [manifestPath, trafficPath, outPath] = process.argv.slice(2);
  if (!manifestPath) {
    console.error('Usage: node diff-engine/analyzer.js <manifest.json> [traffic_log.json] [out.json]');
    process.exit(1);
  }
  const report = analyze({
    manifest: loadJson(manifestPath),
    traffic: loadJson(trafficPath || path.join(SHARED, 'traffic_log.json')),
    tokens: loadJson(path.join(SHARED, 'bait_tokens.json')),
  });
  const out = outPath || path.join(SHARED, 'diff_report.json');
  fs.writeFileSync(out, JSON.stringify(report, null, 2));
  console.log(`[ExtWatch] ${report.verdict} | score ${report.risk_score}/100 | ` +
    `${report.summary.flagged_requests}/${report.summary.total_requests} flagged -> ${out}`);
}

if (require.main === module) main();
module.exports = { analyze, extractDeclaredPatterns };