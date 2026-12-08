#!/usr/bin/env node
// Runs the prebuilt qlayer binary from the platform package npm installed next to this one
// (qlayer-<platform>-<arch>, an optional dependency). qlayer finds qlayer-crypto-worker next
// to itself, so both are run from that package's bin/ directory.
'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const PLATFORMS = {
  'darwin-arm64': 'qlayer-darwin-arm64',
  'linux-x64': 'qlayer-linux-x64',
};
const SOURCE = 'https://github.com/qlayerdev/qlayer-cli#build-from-source';

function fail(message) {
  process.stderr.write(`qlayer: ${message}\n`);
  process.exit(1);
}

function isMusl() {
  if (process.platform !== 'linux') return false;
  try {
    return !process.report.getReport().header.glibcVersionRuntime;
  } catch {
    return false;
  }
}

const key = `${process.platform}-${process.arch}`;
const pkg = PLATFORMS[key];
if (!pkg) {
  fail(`no prebuilt binary for ${key} (prebuilt: ${Object.keys(PLATFORMS).join(', ')}). Build from source: ${SOURCE}`);
}

let dir;
try {
  dir = path.dirname(require.resolve(`${pkg}/package.json`));
} catch {
  if (isMusl()) fail(`the prebuilt Linux binary needs glibc; this system uses musl. Build from source: ${SOURCE}`);
  fail(`the ${pkg} package is not installed. It is an optional dependency: reinstall without --omit=optional or --no-optional (npm install -g qlayer).`);
}

const bin = path.join(dir, 'bin', 'qlayer');
const worker = path.join(dir, 'bin', 'qlayer-crypto-worker');
// Some installers drop the executable bit of files that are not package "bin" entries.
for (const file of [bin, worker]) {
  try {
    fs.accessSync(file, fs.constants.X_OK);
  } catch {
    try {
      fs.chmodSync(file, 0o755);
    } catch {
      // Reported below by spawnSync, or by qlayer when it starts the worker.
    }
  }
}

const result = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit' });
if (result.error) fail(`could not run ${bin}: ${result.error.message}`);
if (result.signal) {
  process.kill(process.pid, result.signal);
} else {
  process.exit(result.status ?? 1);
}
