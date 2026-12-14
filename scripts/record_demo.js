// Records docs/img/demo.gif: a walk through the free features of the web app.
//
//   streamlit run streamlit_app.py --server.port 8501 --server.headless true &
//   npm i -D playwright@1 && npx playwright install chromium   # once
//   node scripts/record_demo.js http://localhost:8501
//
// Needs ffmpeg on PATH. No API key: it only uses the free scanner, attack lab and
// benchmark, so the GIF shows what any visitor can do.
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const URL = process.argv[2] || 'http://localhost:8501';
const OUT = path.join(__dirname, '..', 'docs', 'img', 'demo.gif');
const W = 1280;
const H = 800;

const DEMO_CODE = `import subprocess
import jwt
import requests
from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/orders")
def orders():
    status = request.args.get("status", "open")
    sql = f"SELECT * FROM orders WHERE status = '{status}'"
    return {"rows": db.execute(sql).fetchall()}


@app.route("/ping")
def ping():
    host = request.args["host"]
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True).stdout


@app.route("/me")
def me():
    claims = jwt.decode(request.cookies["token"], options={"verify_signature": False})
    return redirect(request.args.get("next", "/"))
`;

const pause = (page, ms) => page.waitForTimeout(ms);

async function smoothScroll(page, dy, steps = 12) {
  for (let i = 0; i < steps; i += 1) {
    await page.mouse.wheel(0, dy / steps);
    await pause(page, 40);
  }
}

(async () => {
  const videoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'canary-demo-'));
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: W, height: H }, recordVideo: { dir: videoDir, size: { width: W, height: H } } });
  const page = await context.newPage();
  await page.goto(URL, { waitUntil: 'networkidle' });
  await page.waitForSelector('text=Scan code for vulnerabilities', { timeout: 60000 });
  await pause(page, 1500); // let fonts and the stat cards settle before the clip starts
  await page.mouse.move(W / 2, H / 2);
  await pause(page, 2500); // hero + live engine numbers

  // Scan: paste a small Flask app and scan it.
  await smoothScroll(page, 700);
  await page.getByText('Paste', { exact: true }).first().click();
  await pause(page, 900);
  const code = page.getByLabel('Code', { exact: true });
  await code.click();
  await code.fill(DEMO_CODE);
  await page.keyboard.press('Control+Enter');
  await pause(page, 900);
  await page.getByRole('button', { name: 'Scan code' }).click();
  await page.getByText(/^Results ·/).waitFor({ timeout: 30000 });
  await pause(page, 800);
  await smoothScroll(page, 900);
  await pause(page, 2500); // severity counts + first finding with code and fix
  await smoothScroll(page, 700);
  await pause(page, 2500);

  // Attack lab: before / after the shield.
  await smoothScroll(page, -6000, 10);
  await page.getByRole('tab', { name: /Attack lab/ }).click();
  await pause(page, 1200);
  await smoothScroll(page, 900);
  await pause(page, 3000);

  // Benchmark tab.
  await smoothScroll(page, -6000, 10);
  await pause(page, 500);
  await page.getByRole('tab', { name: /Benchmark/ }).click();
  await pause(page, 1000);
  await smoothScroll(page, 700);
  await pause(page, 2600);

  await context.close(); // flushes the video
  await browser.close();

  const webm = fs.readdirSync(videoDir).find((f) => f.endsWith('.webm'));
  const src = path.join(videoDir, webm);
  const palette = path.join(videoDir, 'palette.png');
  const filters = 'fps=7,scale=800:-1:flags=lanczos';
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-ss', '1.5', '-i', src, '-vf', `${filters},palettegen=max_colors=96:stats_mode=diff`, palette]);
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-ss', '1.5', '-i', src, '-i', palette, '-lavfi', `${filters} [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle`, OUT]);
  console.log(`wrote ${OUT} (${(fs.statSync(OUT).size / 1e6).toFixed(1)} MB)`);
})();
