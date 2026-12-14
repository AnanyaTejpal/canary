# Deploying the web app on Streamlit Community Cloud

The app is `streamlit_app.py` at the repository root. Streamlit Community Cloud
installs `requirements.txt` (fully pinned) and reads `.streamlit/config.toml`.
The app needs **no secrets**: visitors who want a live review paste their own
Anthropic API key. Without a key, the injection shield, the attack lab, the
samples with answer keys and the benchmark page all work for free.

## Steps (about 5 minutes)

1. Sign in at <https://share.streamlit.io> with the GitHub account that owns
   the repository, and allow Streamlit to access your repositories when asked.
2. Click **Create app**, then **Deploy a public app from GitHub**.
3. Fill in:
   * **Repository:** `AnanyaTejpal/canary`
   * **Branch:** `main`
   * **Main file path:** `streamlit_app.py`
   * **App URL:** pick a short subdomain, for example `canary-review` (you get
     `https://canary-review.streamlit.app` if it's free).
4. Open **Advanced settings** and set **Python version** to **3.11** (the
   version the pinned requirements were resolved and tested on). Leave
   **Secrets** empty.
5. Click **Deploy**. The first build takes a few minutes. When it finishes,
   check:
   * the Attack lab shows `3/3` neutralised for the first attack;
   * the Benchmark tab shows `38/47`, `0`, `0/60`;
   * "Review with Claude" is disabled until a key is entered.
6. Put the URL in the README: replace `LIVE_DEMO_URL` at the top of
   `README.md`, commit, and push. The app redeploys on every push to `main`.

## Do not

* **Do not add your own API key to Secrets.** The app is public. Anyone could
  run reviews on your account. The code deliberately never reads a key from
  secrets or the environment.
* Do not raise `MAX_SESSION_CAP_USD` or the input limits in
  `src/secure_review/app/core.py` for the public app.

## What to expect

* **Sleeping:** apps on the free tier go to sleep after a period without
  visitors. The first visitor sees a "wake up" button and waits about a
  minute. Open your link before an interview.
* **Resources:** the free tier has limited memory and CPU. The app holds no
  model locally; every heavy step is an API call, so this is fine.
* **Visitors' keys:** a key typed into the app lives only in that browser
  session's server memory, is passed to the Anthropic SDK for that review, and
  is never written to disk or logs. Say this plainly if a recruiter asks, and
  suggest they use a test key with a low spending limit.

## Run it locally

```bash
make install
make app            # or: streamlit run streamlit_app.py
```
