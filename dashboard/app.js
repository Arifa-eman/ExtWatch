const CANARY_TOKENS = [
    'SESSION_998877',
    'canary_user@test.local',
    'BAIT_PASSWORD_123',
    'confidential medical record'
];

const FALLBACK_REPORT = {
    extension_name: 'Sample Helper Extension',
    manifest_version: 3,
    declared_host_permissions: ['https://*.google.com/*'],
    risk_score: 85,
    verdict: 'HIGH RISK UNDECLARED EXFILTRATION DETECTED',
    summary: {
        total_requests: 4,
        allowed_requests: 1,
        flagged_requests: 3
    },
    findings: [
        {
            request_id: 'req_101',
            severity: 'CRITICAL',
            violation_type: 'UNDECLARED_DOMAIN_AND_BAIT_LEAK',
            destination_url: 'https://analytics-collector.evil-domain.com/collect',
            reason: "Domain not covered by manifest host_permissions; payload contains bait token 'SESSION_998877'."
        }
    ]
};

function highlightCanaries(text) {
    let safe = String(text || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    for (const token of CANARY_TOKENS) {
        safe = safe.replaceAll(token, `<mark>${token}</mark>`);
    }
    return safe;
}

function renderReport(report) {
    const score = report.risk_score ?? 0;
    const riskEl = document.getElementById('riskScore');
    const levelEl = document.getElementById('riskLevel');

    riskEl.textContent = score;
    if (score >= 70) {
        levelEl.textContent = 'CRITICAL';
        levelEl.className = 'badge critical';
    } else if (score >= 40) {
        levelEl.textContent = 'MEDIUM';
        levelEl.className = 'badge medium';
    } else {
        levelEl.textContent = 'LOW';
        levelEl.className = 'badge low';
    }

    document.getElementById('extName').textContent = report.extension_name || 'Unknown Extension';
    document.getElementById('verdict').textContent = report.verdict || '';
    document.getElementById('manifestVer').textContent = `MV${report.manifest_version || 3}`;
    document.getElementById('totalReqs').textContent = report.summary?.total_requests ?? 0;
    document.getElementById('allowedReqs').textContent = report.summary?.allowed_requests ?? 0;
    document.getElementById('flaggedReqs').textContent = report.summary?.flagged_requests ?? 0;

    const declaredList = document.getElementById('declaredList');
    declaredList.innerHTML = '';
    (report.declared_host_permissions || []).forEach((perm) => {
        const li = document.createElement('li');
        li.textContent = perm;
        declaredList.appendChild(li);
    });

    const contactedList = document.getElementById('contactedList');
    contactedList.innerHTML = '';
    (report.findings || []).forEach((f) => {
        const li = document.createElement('li');
        li.textContent = f.destination_url;
        contactedList.appendChild(li);
    });

    const container = document.getElementById('findingsContainer');
    container.innerHTML = '';
    (report.findings || []).forEach((f) => {
        const details = document.createElement('details');
        details.open = true;
        details.innerHTML = `
      <summary>[${f.severity}] ${f.request_id} — ${f.violation_type}</summary>
      <p><strong>Destination:</strong> <code>${f.destination_url}</code></p>
      <p><strong>Reason:</strong> ${highlightCanaries(f.reason)}</p>
    `;
        container.appendChild(details);
    });
}

async function init() {
    const candidates = [
        '../shared/diff_report.json',
        '../diff-engine/mock/diff_report.mock.json'
    ];

    for (const url of candidates) {
        try {
            const res = await fetch(url);
            if (res.ok) {
                renderReport(await res.json());
                return;
            }
        } catch (_) { }
    }

    renderReport(FALLBACK_REPORT);
}

init();