const puppeteer = require('puppeteer');
const http = require('http');
const path = require('path');
const fs = require('fs');

const EXTENSION_PATH = path.resolve(__dirname, '..', process.argv[2] || 'test-extensions/malicious-demo');
const OUTPUT_PATH = path.resolve(__dirname, '..', process.argv[3] || 'traffic_log.json');

// Tiny local HTTP server so the extension sees a real http://localhost URL (not blocked file://)
function startLocalBaitServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><title>Mock Bank Portal</title></head><body><h1>Account: BAIT_TOKEN_9981</h1></body></html>');
    });
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({ server, url: `http://127.0.0.1:${port}/account` });
    });
  });
}

(async () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXTENSION_PATH, 'manifest.json'), 'utf8'));
  const { server, url: baitUrl } = await startLocalBaitServer();
  const capturedRequests = [];
  const hookedTargets = new Set();

  console.log(`[ExtWatch] Launching Chromium with extension: ${manifest.name}`);
  const browser = await puppeteer.launch({
    headless: false,
    args: [
      `--disable-extensions-except=${EXTENSION_PATH}`,
      `--load-extension=${EXTENSION_PATH}`,
      '--no-sandbox'
    ]
  });

  async function hookTarget(target) {
    const id = target._targetId || target.url();
    if (hookedTargets.has(id)) return;
    if (target.type() !== 'service_worker' && target.type() !== 'background_page') return;

    hookedTargets.add(id);
    console.log(`[CDP] Hooked ${target.type()}: ${target.url()}`);

    try {
      const client = await target.createCDPSession();
      await client.send('Network.enable');

      client.on('Network.requestWillBeSent', (event) => {
        const req = event.request;
        if (!req.url.startsWith('http')) return;

        capturedRequests.push({
          request_id: event.requestId,
          initiator_context: 'background_service_worker',
          method: req.method,
          url: req.url,
          domain: new URL(req.url).hostname,
          headers: req.headers,
          post_data: req.postData || null
        });
        console.log(`[CAPTURED] ${req.method} -> ${req.url}`);
      });
    } catch (err) {
      console.error(`[CDP Warning] ${err.message}`);
    }
  }

  // Hook existing service workers
  for (const target of browser.targets()) {
    await hookTarget(target);
  }

  // Hook any service worker that starts later
  browser.on('targetcreated', async (target) => {
    await hookTarget(target);
  });

  // Give CDP 1 second to settle, then visit the local http://127.0.0.1 bait URL
  await new Promise((r) => setTimeout(r, 1000));
  const page = await browser.newPage();
  console.log(`[ExtWatch] Navigating to ${baitUrl}...`);
  await page.goto(baitUrl, { waitUntil: 'load' });

  // Wait 3 seconds for background fetch() to fire
  await new Promise((r) => setTimeout(r, 3000));

  const logOutput = {
    extension_id: 'local-test-ext',
    extension_name: manifest.name,
    manifest_version: manifest.manifest_version,
    capture_timestamp: new Date().toISOString(),
    requests: capturedRequests
  };

  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(logOutput, null, 2));
  console.log(`[ExtWatch] Saved ${capturedRequests.length} requests to traffic_log.json`);

  await browser.close();
  server.close();
})();