'use strict';

const { execFile } = require('child_process');
const fs = require('fs/promises');
const path = require('path');
const util = require('util');

const execFileAsync = util.promisify(execFile);
const STORAGE = path.resolve(process.env.STORAGE_DIR || '/srv/storage');

function resolveInside(base, userPath) {
  const full = path.resolve(base, userPath);
  if (full !== base && !full.startsWith(base + path.sep)) {
    throw Object.assign(new Error('path outside storage'), { status: 400 });
  }
  return full;
}

async function readDocument(userId, relPath) {
  const userDir = path.join(STORAGE, String(Number(userId)));
  return fs.readFile(resolveInside(userDir, relPath));
}

async function pdfPageCount(userId, relPath) {
  const file = resolveInside(path.join(STORAGE, String(Number(userId))), relPath);
  const { stdout } = await execFileAsync('pdfinfo', [file]);
  const match = /^Pages:\s+(\d+)$/m.exec(stdout);
  return match ? Number(match[1]) : null;
}

module.exports = { readDocument, pdfPageCount, resolveInside };
