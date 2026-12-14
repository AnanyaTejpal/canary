'use strict';

const { exec, execFile } = require('child_process');
const path = require('path');
const util = require('util');

const execAsync = util.promisify(exec);
const execFileAsync = util.promisify(execFile);
const MEDIA_ROOT = process.env.MEDIA_ROOT || '/var/media';
const SIZES = { small: '160x160', medium: '480x480', large: '1024x1024' };

async function probe(filePath) {
  const { stdout } = await execFileAsync('identify', ['-format', '%w %h', filePath]);
  const [w, h] = stdout.trim().split(' ').map(Number);
  return { width: w, height: h };
}

async function makeThumbnail(uploadName, size) {
  const geometry = SIZES[size] || SIZES.medium;
  const source = path.join(MEDIA_ROOT, 'uploads', path.basename(uploadName));
  const target = path.join(MEDIA_ROOT, 'thumbs', `${size}-${path.basename(uploadName)}`);
  await execAsync(`convert "${source}" -thumbnail ${geometry} "${target}"`);
  return target;
}

async function handleThumbnailRequest(req, res) {
  try {
    const out = await makeThumbnail(req.body.file, req.body.size);
    res.json({ thumbnail: path.basename(out), ...(await probe(out)) });
  } catch (err) {
    res.status(500).json({ error: 'thumbnail failed' });
  }
}

module.exports = { makeThumbnail, handleThumbnailRequest, probe };
