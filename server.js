/**
 * ExtWatch Web Service Backend
 * Serves the Dashboard UI and orchestrates:
 *   - Single Extension Scan (.zip upload -> capture.js -> analyzer.js)
 *   - Version Diff (v1.zip + v2.zip -> capture.js -> version_diff.js)
 *   - Persistent Watchlist & Scan History (shared/baselines/)
 *   - Automated Cloud Sync (git pull --ff-only origin main)
 */

const express = require('express');
const multer = require('multer');
const AdmZip = require('adm-zip');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const app = express();
const PORT = 4000;
const ROOT_DIR = __dirname;

const UPLOADS_DIR = path.join(ROOT_DIR, 'uploads');
const TEMP_DIR = path.join(ROOT_DIR, 'temp_scans');
const BASELINES_DIR = path.join(ROOT_DIR, 'shared', 'baselines');
const WATCHLIST_FILE = path.join(BASELINES_DIR, 'watchlist.json');
const HISTORY_FILE = path.join(BASELINES_DIR, 'scan_history.json');

// Ensure directories exist
[UPLOADS_DIR, TEMP_DIR, BASELINES_DIR].forEach((dir) => {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
});
if (!fs.existsSync(WATCHLIST_FILE)) fs.writeFileSync(WATCHLIST_FILE, '[]');
if (!fs.existsSync(HISTORY_FILE)) fs.writeFileSync(HISTORY_FILE, '[]');

app.use(express.json());
app.use(express.static(path.join(ROOT_DIR, 'dashboard')));

const upload = multer({ dest: UPLOADS_DIR });

function extractExtensionZip(zipPath, targetDir) {
  fs.mkdirSync(targetDir, { recursive: true });
  const zip = new AdmZip(zipPath);
  zip.extractAllTo(targetDir, true);

  // Handle zips that wrap files inside a single top-level folder
  const manifestPath = path.join(targetDir, 'manifest.json');
  if (fs.existsSync(manifestPath)) return targetDir;

  const entries = fs.readdirSync(targetDir, { withFileTypes: true });
  const subDir = entries.find((e) => e.isDirectory());
  if (subDir && fs.existsSync(path.join(targetDir, subDir.name, 'manifest.json'))) {
    return path.join(targetDir, subDir.name);
  }
  throw new Error('Invalid extension .zip: manifest.json not found.');
}

function appendHistory(entry) {
  const history = JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8'));
  history.unshift({ id: Date.now().toString(), timestamp: new Date().toISOString(), ...entry });
  fs.writeFileSync(HISTORY_FILE, JSON.stringify(history.slice(0, 50), null, 2));
}

function readJsonSafe(filePath, fallback = null) {
  try {
    return fs.existsSync(filePath) ? JSON.parse(fs.readFileSync(filePath, 'utf8')) : fallback;
  } catch {
    return fallback;
  }
}

function syncFromCloud() {
  try {
    const out = execSync('git pull --ff-only origin main', {
      cwd: ROOT_DIR,
      encoding: 'utf8',
      stdio: 'pipe',
    });
    console.log('[ExtWatch Sync]', out.trim() || 'Already up to date.');
    return { ok: true, output: out.trim() || 'Already up to date.' };
  } catch (err) {
    const msg = err.stderr?.toString().trim() || err.message;
    console.warn('[ExtWatch Sync] Skipped:', msg);
    return { ok: false, output: msg };
  }
}

// ---------- API ROUTES ----------

// 1. Single Extension Scan
app.post('/api/scan', upload.single('extension'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No .zip file uploaded.' });

  const scanId = `scan_${Date.now()}`;
  const extractDir = path.join(TEMP_DIR, scanId);
  const trafficOut = path.join(TEMP_DIR, `${scanId}_traffic.json`);

  try {
    const extDir = extractExtensionZip(req.file.path, extractDir);
    const relExtDir = path.relative(ROOT_DIR, extDir);
    const relTraffic = path.relative(ROOT_DIR, trafficOut);

    // Run CDP capture
    execSync(`node cdp-engine/capture.js "${relExtDir}" "${relTraffic}"`, {
      cwd: ROOT_DIR,
      stdio: 'inherit',
    });

    // Run analyzer if present
    let analysis = null;
    const analyzerPath = path.join(ROOT_DIR, 'diff-engine', 'analyzer.js');
    if (fs.existsSync(analyzerPath)) {
      try {
        execSync(`node diff-engine/analyzer.js "${relExtDir}" "${relTraffic}"`, {
          cwd: ROOT_DIR,
          stdio: 'inherit',
        });
        analysis = readJsonSafe(path.join(ROOT_DIR, 'analysis_report.json'));
      } catch {
        // Fallback if analyzer expects different CLI args
      }
    }

    const traffic = readJsonSafe(trafficOut, { requests: [] });
    const manifest = readJsonSafe(path.join(extDir, 'manifest.json'), {});

    const result = {
      type: 'SINGLE_SCAN',
      extension_name: manifest.name || req.file.originalname,
      version: manifest.version || 'unknown',
      total_requests: traffic.requests.length,
      contacted_domains: [...new Set(traffic.requests.map((r) => r.domain || r.destination_domain))],
      requests: traffic.requests,
      analysis,
    };

    appendHistory({
      type: 'SINGLE_SCAN',
      name: result.extension_name,
      version: result.version,
      verdict: analysis?.verdict || (traffic.requests.length > 0 ? 'TRAFFIC_DETECTED' : 'CLEAN'),
      domains: result.contacted_domains,
    });

    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  } finally {
    fs.rmSync(req.file.path, { force: true });
    fs.rmSync(extractDir, { recursive: true, force: true });
  }
});

// 2. Version Diff (v1 -> v2)
app.post(
  '/api/diff',
  upload.fields([
    { name: 'v1', maxCount: 1 },
    { name: 'v2', maxCount: 1 },
  ]),
  (req, res) => {
    const v1File = req.files?.v1?.[0];
    const v2File = req.files?.v2?.[0];
    if (!v1File || !v2File) {
      return res.status(400).json({ error: 'Both v1 and v2 .zip files are required.' });
    }

    const runId = `diff_${Date.now()}`;
    const v1Extract = path.join(TEMP_DIR, `${runId}_v1`);
    const v2Extract = path.join(TEMP_DIR, `${runId}_v2`);
    const v1Log = path.join(TEMP_DIR, `${runId}_v1_traffic.json`);
    const v2Log = path.join(TEMP_DIR, `${runId}_v2_traffic.json`);

    try {
      const v1Dir = extractExtensionZip(v1File.path, v1Extract);
      const v2Dir = extractExtensionZip(v2File.path, v2Extract);

      execSync(
        `node cdp-engine/capture.js "${path.relative(ROOT_DIR, v1Dir)}" "${path.relative(ROOT_DIR, v1Log)}"`,
        { cwd: ROOT_DIR, stdio: 'inherit' }
      );
      execSync(
        `node cdp-engine/capture.js "${path.relative(ROOT_DIR, v2Dir)}" "${path.relative(ROOT_DIR, v2Log)}"`,
        { cwd: ROOT_DIR, stdio: 'inherit' }
      );
      execSync(
        `node diff-engine/version_diff.js "${path.relative(ROOT_DIR, v1Dir)}" "${path.relative(ROOT_DIR, v2Dir)}" "${path.relative(ROOT_DIR, v1Log)}" "${path.relative(ROOT_DIR, v2Log)}"`,
        { cwd: ROOT_DIR, stdio: 'inherit' }
      );

      const report = readJsonSafe(path.join(ROOT_DIR, 'version_diff_report.json'), {});
      appendHistory({
        type: 'VERSION_DIFF',
        name: report.extension_name || v2File.originalname,
        version: `${report.baseline_version} -> ${report.target_version}`,
        verdict: report.verdict || 'UNKNOWN',
        domains: report.newly_introduced_domains || [],
      });

      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err.message });
    } finally {
      [v1File.path, v2File.path].forEach((f) => fs.rmSync(f, { force: true }));
      [v1Extract, v2Extract].forEach((d) => fs.rmSync(d, { recursive: true, force: true }));
    }
  }
);

// 3. Watchlist & Automated Baseline Check
app.get('/api/watchlist', (req, res) => {
  res.json(readJsonSafe(WATCHLIST_FILE, []));
});

app.post('/api/watchlist/check', (req, res) => {
  try {
    const output = execSync('node baseline-monitor.js check', {
      cwd: ROOT_DIR,
      encoding: 'utf8',
    });
    res.json({ output, watchlist: readJsonSafe(WATCHLIST_FILE, []) });
  } catch (err) {
    res.status(500).json({ error: err.message, output: err.stdout || '' });
  }
});

// 4. Persistent Scan History
app.get('/api/history', (req, res) => {
  res.json(readJsonSafe(HISTORY_FILE, []));
});

// 5. Manual Cloud Sync Endpoint
app.post('/api/sync', (req, res) => {
  res.json(syncFromCloud());
});

// Initial sync on startup & periodic sync every 15 minutes
syncFromCloud();
setInterval(syncFromCloud, 15 * 60 * 1000);

app.listen(PORT, () => {
  console.log(`\n[ExtWatch] Dashboard running at http://localhost:${PORT}\n`);
});