const fs = require('fs');
const path = require('path');
const http = require('http');
const puppeteer = require('puppeteer');

const EXTENSION_PATH = path.resolve(__dirname, '..', process.argv[2] || 'test-extensions/malicious-demo');
const OUTPUT_PATH = path.resolve(__dirname, '..', process.argv[3] || 'traffic_log.json');

const manifest = JSON.parse(fs.readFileSync(path.join(EXTENSION_PATH, 'manifest.json'), 'utf8'));

// Start a lightweight local honeypot server
function startBaitServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`
        <!DOCTYPE html>
        <html>
          <head><title>Account Portal</title></head>
          <body>
            <h1>Welcome back, canary_user@test.local</h1>
            <input type="hidden" id="session_token" value="BAIT_TOKEN_9981" />
          </body>
        </html>
      `);
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port });
    });
  });
}

(async () => {
  const { server, port } = await startBaitServer();
  const capturedRequests = [];

  console.log(`[ExtWatch] Launching Chromium with extension: ${manifest.name}`);

  const browser = await puppeteer.launch({
    headless: false,
    args: [
      `--disable-extensions-except=${EXTENSION_PATH}`,
      `--load-extension=${EXTENSION_PATH}`,
      '--no-sandbox',
      '--disable-setuid-sandbox'
    ]
  });

  const attachCDP = async (target) => {
    try {
      const targetUrl = target.url();
      if (!targetUrl.startsWith('chrome-extension://')) return;

      const client = await target.createCDPSession();
      await client.send('Network.enable');

      console.log(`[CDP] Hooked ${target.type()}: ${targetUrl}`);

      client.on('Network.requestWillBeSent', (params) => {
        const req = params.request;
        if (!req.url || req.url.startsWith('chrome-extension://') || req.url.startsWith('data:')) {
          return;
        }

        let domain = '';
        try {
          domain = new URL(req.url).hostname;
        } catch {
          domain = req.url;
        }

        console.log(`[CAPTURED] ${req.method} -> ${req.url}`);

        capturedRequests.push({
          request_id: params.requestId,
          source_context: target.type(),
          initiator_url: targetUrl,
          method: req.method,
          destination_url: req.url,
          destination_domain: domain,
          url: req.url,
          domain,
          resource_type: params.type || 'Other',
          headers: req.headers || {},
          post_payload: req.postData || null,
          post_data: req.postData || null
        });
      });
    } catch (err) {
      // Ignore transient/closed targets
    }
  };

  // Hook existing and future extension targets (including service workers)
  browser.on('targetcreated', attachCDP);
  const existingTargets = browser.targets();
  for (const t of existingTargets) {
    await attachCDP(t);
  }

  // Trigger extension activity by visiting the local bait page
  const page = await browser.newPage();
  const baitUrl = `http://127.0.0.1:${port}/account`;
  console.log(`[ExtWatch] Navigating to ${baitUrl}...`);
  await page.goto(baitUrl, { waitUntil: 'networkidle2' }).catch(() => {});

  // Wait briefly for async service-worker beacons to fire
  await new Promise((r) => setTimeout(r, 3000));

  const output = {
    extension_id: manifest.name.toLowerCase().replace(/\s+/g, '_'),
    extension_name: manifest.name,
    capture_timestamp: new Date().toISOString(),
    requests: capturedRequests
  };

  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(output, null, 2));
  console.log(`[ExtWatch] Saved ${capturedRequests.length} requests to ${path.basename(OUTPUT_PATH)}`);

  await browser.close();
  server.close();
})();