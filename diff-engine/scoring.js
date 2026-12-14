'use strict';

const POINTS = { UNDECLARED_DOMAIN: 40, BAIT_LEAK: 50, ENCODED_PAYLOAD: 20 };

function severityFor(v) {
  if (v.includes('BAIT_LEAK')) return 'CRITICAL';
  if (v.includes('UNDECLARED_DOMAIN') && v.includes('ENCODED_PAYLOAD')) return 'HIGH';
  if (v.includes('UNDECLARED_DOMAIN')) return 'MEDIUM';
  return 'LOW';
}

// Each violation TYPE counts once for the whole extension, capped at 100
function overallScore(findings) {
  const types = new Set(findings.flatMap((f) => f.violations));
  const total = [...types].reduce((sum, t) => sum + POINTS[t], 0);
  return Math.min(100, total);
}

function verdictFor(score) {
  if (score === 0) return 'CLEAN - NO VIOLATIONS DETECTED';
  if (score < 40) return 'LOW RISK - MINOR ANOMALIES';
  if (score < 70) return 'MEDIUM RISK - UNDECLARED NETWORK ACTIVITY';
  return 'HIGH RISK - UNDECLARED EXFILTRATION DETECTED';
}

module.exports = { POINTS, severityFor, overallScore, verdictFor };