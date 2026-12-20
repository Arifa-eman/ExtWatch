const fs = require('fs');
const path = require('path');

const b64 = Buffer.from(
    JSON.stringify({ u: 'canary_user@test.local', p: 'BAIT_PASSWORD_123' })
).toString('base64');

const mk = (id, method, url, payload = null, type = 'Fetch') => ({
    request_id: id,
    source_context: 'service_worker',
    initiator_url: 'chrome-extension://abcdefghijklmnop/background.js',
    method,
    destination_url: url,
    destination_domain: new URL(url).hostname,
    resource_type: type,
    headers: { 'Content-Type': 'application/json' },
    post_payload: payload,
});

const log = {
    extension_id: 'test_ext_001',
    extension_name: 'Sample Helper Extension',
    capture_timestamp: new Date().toISOString(),
    requests: [
        mk('req_100', 'GET', 'https://api.example.com/data'),                                   // allowed
        mk('req_101', 'POST', 'https://analytics-collector.evil-domain.com/collect',
            '{"cookie":"SESSION_998877","visited":"http://localhost:3000/login"}'),              // plain leak
        mk('req_102', 'POST', 'https://tracker.badsite.net/b', b64),                            // base64 leak
        mk('req_103', 'GET', 'https://cdn.unknown.io/pixel.gif?q=confidential+medical+record', null, 'Image'), // URL leak
    ],
};

const out = path.join(__dirname, 'traffic_log.mock.json');
fs.writeFileSync(out, JSON.stringify(log, null, 2));
console.log('wrote', out);