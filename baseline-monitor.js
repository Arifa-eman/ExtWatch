/**
 * ExtWatch - Automated Baseline Monitor (Option 1)
 *
 * Stores v1 behavioral baselines in shared/baselines/ and triggers
 * the heavy Puppeteer/CDP capture + version_diff ONLY when a new
 * version number is detected.
 *
 * Usage:
 *   node baseline-monitor.js add <name> <extensionDir>
 *   node baseline-monitor.js check
 *   node baseline-monitor.js list
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const ROOT_DIR = __dirname;
const BASELINES_DIR = path.join(ROOT_DIR, 'shared', 'baselines');
const WATCHLIST_FILE = path.join(BASELINES_DIR, 'watchlist.json');
const DEFAULT_DIFF_OUTPUT = path.join(ROOT_DIR, 'version_diff_report.json');

function ensureStorage() {
  if (!fs.existsSync(BASELINES_DIR)) {
    fs.mkdirSync(BASELINES_DIR, { recursive: true });
  }
  if (!fs.existsSync(WATCHLIST_FILE)) {
    fs.writeFileSync(WATCHLIST_FILE, JSON.stringify([], null, 2));
  }
}

function loadWatchlist() {
  ensureStorage();
  return JSON.parse(fs.readFileSync(WATCHLIST_FILE, 'utf8'));
}

function saveWatchlist(list) {
  ensureStorage();
  fs.writeFileSync(WATCHLIST_FILE, JSON.stringify(list, null, 2));
}

function readManifest(extDir) {
  const manifestPath = path.join(extDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`manifest.json not found in ${extDir}`);
  }
  return JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
}

function runSandboxCapture(extDir, outFile) {
  const relExtDir = path.relative(ROOT_DIR, extDir);
  const relOutFile = path.relative(ROOT_DIR, outFile);
  console.log(`[Monitor] Spinning up CDP sandbox for: ${relExtDir}`);
  execSync(`node cdp-engine/capture.js "${relExtDir}" "${relOutFile}"`, {
    stdio: 'inherit',
    cwd: ROOT_DIR,
  });
}

function runVersionDiff(v1Dir, v2Dir, v1LogPath, v2LogPath, savedReportPath) {
  const relV1Dir = path.relative(ROOT_DIR, v1Dir);
  const relV2Dir = path.relative(ROOT_DIR, v2Dir);
  const relV1Log = path.relative(ROOT_DIR, v1LogPath);
  const relV2Log = path.relative(ROOT_DIR, v2LogPath);

  console.log(`[Monitor] Running behavioral version-diff...`);
  execSync(
    `node diff-engine/version_diff.js "${relV1Dir}" "${relV2Dir}" "${relV1Log}" "${relV2Log}"`,
    { stdio: 'inherit', cwd: ROOT_DIR }
  );

  // Archive a copy of version_diff_report.json inside shared/baselines/
  if (fs.existsSync(DEFAULT_DIFF_OUTPUT)) {
    fs.copyFileSync(DEFAULT_DIFF_OUTPUT, savedReportPath);
  }
}

/**
 * Adds an extension's current version as the stored v1 baseline.
 */
function addBaseline(name, extDir) {
  const absDir = path.resolve(ROOT_DIR, extDir);
  const manifest = readManifest(absDir);

  // Save a snapshot of the v1 manifest so version_diff.js can compare perms later
  const snapshotDir = path.join(BASELINES_DIR, `${name}_v${manifest.version}_manifest`);
  fs.mkdirSync(snapshotDir, { recursive: true });
  fs.copyFileSync(
    path.join(absDir, 'manifest.json'),
    path.join(snapshotDir, 'manifest.json')
  );

  const baselineTrafficPath = path.join(BASELINES_DIR, `${name}_v${manifest.version}_traffic.json`);

  // Capture initial runtime baseline
  runSandboxCapture(absDir, baselineTrafficPath);

  const list = loadWatchlist().filter((item) => item.name !== name);
  list.push({
    name,
    sourceDir: absDir,
    currentVersion: manifest.version,
    baselineManifestDir: snapshotDir,
    baselineTrafficFile: baselineTrafficPath,
    lastChecked: new Date().toISOString(),
    lastStatus: 'BASELINE_SAVED',
    latestDiffReport: null,
  });

  saveWatchlist(list);
  console.log(`\n[Monitor] Saved baseline for "${name}" (v${manifest.version}).`);
  console.log(`[Monitor] Baseline traffic: ${path.relative(ROOT_DIR, baselineTrafficPath)}`);
}

/**
 * Lightweight version check:
 * Spins up Chromium/Puppeteer ONLY if the version number changed.
 */
function checkForUpdates() {
  const list = loadWatchlist();
  if (list.length === 0) {
    console.log('[Monitor] Watchlist is empty. Add one with: node baseline-monitor.js add <name> <extDir>');
    return;
  }

  console.log(`[Monitor] Checking ${list.length} watched extension(s)...\n`);
  let updatesDetected = 0;

  for (const item of list) {
    const manifest = readManifest(item.sourceDir);
    item.lastChecked = new Date().toISOString();

    if (manifest.version === item.currentVersion) {
      console.log(`[OK] ${item.name} is still v${manifest.version} (no sandbox needed).`);
      continue;
    }

    updatesDetected++;
    console.log(`\n[ALERT] ${item.name} updated: v${item.currentVersion} -> v${manifest.version}`);

    const newTrafficPath = path.join(BASELINES_DIR, `${item.name}_v${manifest.version}_traffic.json`);
    const savedDiffPath = path.join(
      BASELINES_DIR,
      `${item.name}_diff_${item.currentVersion}_to_${manifest.version}.json`
    );

    // 1. Run heavy CDP capture ONLY because version changed
    runSandboxCapture(item.sourceDir, newTrafficPath);

    // 2. Compare new behavior against stored v1 manifest snapshot & traffic log
    runVersionDiff(
      item.baselineManifestDir,
      item.sourceDir,
      item.baselineTrafficFile,
      newTrafficPath,
      savedDiffPath
    );

    const diffData = JSON.parse(fs.readFileSync(savedDiffPath, 'utf8'));

    // 3. Snapshot the new manifest as the next baseline
    const newSnapshotDir = path.join(BASELINES_DIR, `${item.name}_v${manifest.version}_manifest`);
    fs.mkdirSync(newSnapshotDir, { recursive: true });
    fs.copyFileSync(
      path.join(item.sourceDir, 'manifest.json'),
      path.join(newSnapshotDir, 'manifest.json')
    );

    item.lastStatus = diffData.verdict;
    item.latestDiffReport = savedDiffPath;
    item.currentVersion = manifest.version;
    item.baselineManifestDir = newSnapshotDir;
    item.baselineTrafficFile = newTrafficPath;

    console.log(`[ALERT] Verdict: ${diffData.verdict}`);
    console.log(`[ALERT] Archived diff report: ${path.relative(ROOT_DIR, savedDiffPath)}\n`);
  }

  saveWatchlist(list);
  console.log(`[Monitor] Check complete. Updates detected: ${updatesDetected}`);
}

function listWatchlist() {
  const list = loadWatchlist();
  if (list.length === 0) {
    console.log('[Monitor] No extensions in watchlist yet.');
    return;
  }
  console.table(
    list.map((i) => ({
      Name: i.name,
      Version: i.currentVersion,
      Status: i.lastStatus,
      LastChecked: i.lastChecked,
    }))
  );
}

// CLI Router
const [cmd, arg1, arg2] = process.argv.slice(2);
if (cmd === 'add' && arg1 && arg2) {
  addBaseline(arg1, arg2);
} else if (cmd === 'check') {
  checkForUpdates();
} else if (cmd === 'list') {
  listWatchlist();
} else {
  console.log(`
ExtWatch Automated Baseline Monitor
Commands:
  node baseline-monitor.js add <name> <extensionFolder>   Save initial v1 baseline
  node baseline-monitor.js check                          Check watchlist & auto-diff changes
  node baseline-monitor.js list                           View watched extensions
  `);
}