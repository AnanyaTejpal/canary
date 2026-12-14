# Deploying the web app on Streamlit Community Cloud

The app is `streamlit_app.py` at the repository root. Streamlit Community Cloud
installs `requirements.txt` (fully pinned) and reads `.streamlit/config.toml`.
The app needs **no secrets and costs nothing**: the scanner, the injection
shield, the attack lab and the benchmark are free and keyless. The optional AI
review uses a visitor's own Anthropic API key.

## Steps (about 5 minutes)

1. Sign in at <https://share.streamlit.io> with the GitHub account that owns
   the repository, and allow Streamlit to access your repositories when asked.
2. Click **Create app**, then **Deploy a public app from GitHub**.
3. Fill in:
   * **Repository:** `AnanyaTejpal/canary-llm-security-reviewer`
   * **Branch:** `main`
   * **Main file path:** `streamlit_app.py`
   * **App URL:** pick a short subdomain, for example `canary-review` (you get
     `https://canary-review.streamlit.app` if it's free).
4. Open **Advanced settings** and set **Python version** to **3.11** (the
   version the pinned requirements were resolved and tested on). Leave
   **Secrets** empty.
5. Click **Deploy**. The first build takes a few minutes. When it finishes,
   check:
   * the page opens on results for the example Flask app (2 critical, 3 high, 1 medium);
   * the hero shows `54/67`, `96%`, `0/16`, `38/47`;
   * **Scan → GitHub repo → `OWASP/NodeGoat` → Scan repository** returns
     findings and a share link;
   * the Attack lab shows `3/3` neutralised for the first attack;
   * "Review with Claude" is disabled until a visitor enters their own key.
6. The app redeploys on every push to `main`.

## Do not

* **Do not add your own API key to Secrets.** The app is public and the code
  deliberately never reads a key from secrets or the environment, so it would
  do nothing; it would only sit there as a liability.
* Do not commit a key, or a `.streamlit/secrets.toml`, to the repository.
  (`.gitignore` covers both `.env` and `.streamlit/secrets.toml`.)
* Do not raise `MAX_SESSION_CAP_USD` or the scan limits in
  `src/secure_review/engine/scanner.py` far beyond the defaults on a public app.

## What to expect

* **Sleeping:** apps on the free tier go to sleep after a period without
  visitors. The first visitor sees a "wake up" button and waits about a
  minute. Open your link before an interview.
* **Resources:** the free tier has limited memory and CPU. A scan of a few
  hundred files takes a few seconds; repo downloads are capped at 25 MB and
  results for the same commit are cached for an hour.
* **Visitors' keys:** a key typed into the app lives only in that browser
  session's server memory, is passed to the Anthropic SDK for that review, and
  is never written to disk or logs. Say this plainly if a recruiter asks, and
  suggest they use a test key with a low spending limit.

## Run it locally

```bash
make install
make app            # or: streamlit run streamlit_app.py
```
