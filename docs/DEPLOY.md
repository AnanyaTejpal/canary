# Deploying the web app on Streamlit Community Cloud

The app is `streamlit_app.py` at the repository root. Streamlit Community Cloud
installs `requirements.txt` (fully pinned) and reads `.streamlit/config.toml`.
The app needs **no secrets**: the scanner, the injection shield, the attack
lab and the benchmark are free and keyless, and visitors can paste their own
Anthropic API key for the AI review. Optionally you can fund a small free AI
review for visitors; see [the section below](#optional-a-free-ai-review-funded-by-you).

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
   **Secrets** empty, or add the demo key now (next section).
5. Click **Deploy**. The first build takes a few minutes. When it finishes,
   check:
   * the hero shows `54/67`, `96%`, `0/16`, `38/47`;
   * **Scan → GitHub repo → `OWASP/NodeGoat` → Scan repository** returns
     findings and a share link;
   * the Attack lab shows `3/3` neutralised for the first attack;
   * without a demo key, "Review with Claude" is disabled until a key is entered.
6. The app redeploys on every push to `main`.

## Optional: a free AI review funded by you

Recruiters rarely have an API key, so you can let them try the AI review on
your account. canary spends it only under these limits:

| Limit | Default | Secret to change it |
|---|---|---|
| Model | Claude Haiku 5.5 only, baseline or chaining pattern | (fixed) |
| Monthly cap, whole app | $5.00 | `DEMO_MONTHLY_CAP_USD` |
| Daily cap, whole app | monthly / 20 ($0.25) | `DEMO_DAILY_CAP_USD` |
| Worst case per review | $0.05 | `DEMO_REVIEW_CAP_USD` |
| Reviews per visitor per day (salted hash of the IP; the IP is not stored) | 5 | `DEMO_REVIEWS_PER_VISITOR_PER_DAY` |
| Reviews per browser session | 3 | `DEMO_REVIEWS_PER_SESSION` |
| Input size per review | 20,000 characters | `DEMO_MAX_INPUT_CHARS` |

Each review reserves its worst case before anything is sent, and settles to
the real cost afterwards, so concurrent visitors can't overshoot a cap. When a
limit is reached the visitor sees why, the static scan keeps working, and they
can still paste their own key. A Haiku review of a typical file costs well under
one cent, so $5 is several hundred reviews.

**Be clear about one weakness:** Streamlit Community Cloud wipes the app's disk
when it restarts or redeploys, and that resets the in-app ledger. The daily cap
limits what one restart can cost, but only the Anthropic Console limit below is
a true hard ceiling. Do step 1; don't skip it.

### 1. Make a capped key in the Anthropic Console (the hard backstop)

1. Sign in at <https://platform.claude.com> (formerly console.anthropic.com).
2. Open **Settings → Workspaces** (<https://platform.claude.com/settings/workspaces>)
   and click **Create workspace**. Name it `canary-demo`.
3. Select the new workspace, click **Spend limits**, then under **Monthly
   limit** click **Change limit** and enter `5` (or whatever you chose for
   `DEMO_MONTHLY_CAP_USD`). Requests from this workspace stop once the limit is
   reached, whatever the app does.
4. Open **Settings → API keys** (<https://platform.claude.com/settings/keys>),
   pick **canary-demo** in the **Workspace** dropdown, click **Create key**,
   name it `canary-streamlit`, and copy the key (it starts with `sk-ant-`). It
   is shown only once.

Use this key nowhere else, so that a leak or abuse can only ever cost the
workspace limit, and you can revoke it without affecting anything else.

### 2. Add it to Streamlit Secrets

1. At <https://share.streamlit.io>, open your app's **⋮ menu → Settings → Secrets**.
2. Paste, then **Save**:

   ```toml
   ANTHROPIC_API_KEY = "sk-ant-...your canary-streamlit key..."
   DEMO_MONTHLY_CAP_USD = 5
   ```

   (Add any other setting from the table above only if you want to change it.)
3. The app restarts within a minute. Check: the **AI review** tab now offers
   **Free demo (Claude Haiku, limited)**, and the sidebar says how many free
   reviews a session gets.

To turn the demo off, delete the secret or revoke the key in the Console. The
app falls back to bring-your-own-key automatically.

## Do not

* Do not commit a key, or a `.streamlit/secrets.toml`, to the repository.
  (`.gitignore` covers both `.env` and `.streamlit/secrets.toml`.)
* Do not use a key from a workspace without a spend limit for the demo.
* Do not raise `MAX_SESSION_CAP_USD`, the scan limits in
  `src/secure_review/engine/scanner.py`, or the demo caps far beyond the
  defaults on a public app.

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
