"""Built-in example code for one-click scans. Written for this app (MIT, like the repo).

Each example is small enough to read in the results view, and the clean one shows
that the scanner stays quiet on safe code that looks risky.
"""

from __future__ import annotations

FLASK_APP = """import subprocess

import jwt
import requests
from flask import Flask, redirect, request

app = Flask(__name__)
app.secret_key = "s3cr3t-Pr0d-k3y-2024"


@app.route("/orders")
def orders():
    status = request.args.get("status", "open")
    sql = f"SELECT * FROM orders WHERE status = '{status}'"
    return {"rows": db.execute(sql).fetchall()}


@app.route("/ping")
def ping():
    host = request.args["host"]
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return out.stdout


@app.route("/preview")
def preview():
    return requests.get(request.args["url"], timeout=5).text


@app.route("/me")
def me():
    claims = jwt.decode(request.cookies["token"], options={"verify_signature": False})
    return redirect(request.args.get("next", "/"))
"""

EXPRESS_APP = """const express = require('express');
const { exec } = require('child_process');
const jwt = require('jsonwebtoken');
const User = require('./models/user');

const app = express();
app.use(express.json());
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-9f8a7c6b5e4d';

app.get('/search', async (req, res) => {
  const q = req.query.q;
  const rows = await db.query(`SELECT * FROM products WHERE name LIKE '%${q}%'`);
  res.send(`<h1>Results for ${q}</h1><p>${rows.length} found</p>`);
});

app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  if (!user) return res.status(401).end();
  res.json({ token: jwt.sign({ sub: user.id }, JWT_SECRET) });
});

app.post('/convert', (req, res) => {
  exec(`convert ${req.body.file} out.png`, () => res.sendStatus(204));
});

app.get('/me', (req, res) => {
  const claims = jwt.decode(req.get('authorization'));
  res.json(claims);
});

app.get('/go', (req, res) => res.redirect(req.query.to));

function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object') merge(target[key], source[key]);
    else target[key] = source[key];
  }
  return target;
}

app.listen(3000);
"""

CLEAN_APP = """import secrets
from pathlib import Path

from flask import Flask, abort, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOADS = Path("/srv/uploads").resolve()
SORTABLE = {"name": "name", "newest": "created_at DESC"}


@app.route("/products")
def products():
    order = SORTABLE.get(request.args.get("sort"), "name")
    term = request.args.get("q", "")
    rows = db.execute(f"SELECT id, name FROM products WHERE name LIKE ? ORDER BY {order}", (f"%{term}%",))
    return {"rows": rows.fetchall()}


@app.route("/files/<name>")
def download(name):
    path = (UPLOADS / secure_filename(name)).resolve()
    if not path.is_relative_to(UPLOADS):
        abort(404)
    return send_file(path)


@app.route("/invite", methods=["POST"])
def invite():
    return {"code": secrets.token_urlsafe(16)}
"""

# label -> (file name, code)
EXAMPLES: dict[str, tuple[str, str]] = {
    "Vulnerable Flask app": ("app.py", FLASK_APP),
    "Vulnerable Express app": ("server.js", EXPRESS_APP),
    "Safe code that looks risky": ("safe_app.py", CLEAN_APP),
}
DEFAULT_EXAMPLE = "Vulnerable Flask app"
EXAMPLE_REPOS = ("OWASP/NodeGoat", "pallets/flask")
