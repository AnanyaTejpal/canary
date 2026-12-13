'use strict';

const { exec } = require('child_process');
const path = require('path');

const EXPORT_DIR = '/var/app/exports';

function runExport(format, callback) {
  const outFile = path.join(EXPORT_DIR, `orders-${Date.now()}.${format}`);
  exec(`report-cli export --table orders --format ${format} --out ${outFile}`, { timeout: 60000 }, (err) => {
    callback(err, outFile);
  });
}

module.exports = { runExport };
