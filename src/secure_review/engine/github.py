# ruff: noqa: E501
"""Fetch a public GitHub repository as a tarball, safely, without git or credentials.

* Only ``https://github.com/<owner>/<repo>`` URLs (optionally ``/tree/<ref>``) are
  accepted; owner, repo and ref are checked against strict patterns, so the
  request can only ever go to ``codeload.github.com``.
* The download is streamed with a byte cap and a timeout.
* The archive is read in memory. Nothing is written to disk, nothing is executed,
  links and device files are ignored, and only source files with supported
  suffixes are kept, within the scanner's file and size limits.
* The commit SHA comes from the archive's pax header, so a scan can be repeated
  exactly (permalinks pin the SHA).
"""

from __future__ import annotations

import io
import re
import tarfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath

from secure_review.engine.scanner import DEFAULT_LIMITS, SUPPORTED_SUFFIXES, Limits

MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024
TIMEOUT_S = 20
SKIP_DIRS = {
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".git",
    "venv",
    ".venv",
    "site-packages",
    "__pycache__",
    "coverage",
    ".next",
    "out",
    "bower_components",
    "third_party",
}
_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO = r"[A-Za-z0-9._-]{1,100}"
_REF = r"[A-Za-z0-9._/-]{1,100}"
URL_RE = re.compile(rf"^(?:https?://)?(?:www\.)?github\.com/({_OWNER})/({_REPO}?)(?:\.git)?(?:/tree/({_REF}))?/?$")
SHORT_RE = re.compile(rf"^({_OWNER})/({_REPO})$")


class FetchError(Exception):
    """A user-facing problem with the repository URL or the download."""


@dataclass(frozen=True)
class RepoRef:
    owner: str
    repo: str
    ref: str = "HEAD"

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def tarball_url(self) -> str:
        return f"https://codeload.github.com/{self.owner}/{self.repo}/tar.gz/{self.ref}"

    def web_url(self, sha: str | None = None) -> str:
        return f"https://github.com/{self.slug}/tree/{sha or self.ref}"


@dataclass
class RepoFiles:
    ref: RepoRef
    sha: str | None
    files: dict[str, str]
    skipped: int
    notes: list[str]


def parse_repo_url(text: str, ref: str | None = None) -> RepoRef:
    text = re.split(r"[?#]", (text or "").strip(), maxsplit=1)[0]
    m = URL_RE.match(text)
    if m:
        owner, repo, url_ref = m.group(1), m.group(2), m.group(3)
    else:
        m2 = SHORT_RE.match(text)
        if not m2:
            raise FetchError("Enter a public GitHub repository URL like https://github.com/owner/repo")
        owner, repo, url_ref = m2.group(1), m2.group(2), None
    if repo.endswith(".git"):
        repo = repo[:-4]
    chosen = ref or url_ref or "HEAD"
    if not re.fullmatch(_REF, chosen) or ".." in chosen or chosen.startswith("/"):
        raise FetchError("That branch, tag or commit name isn't valid.")
    if repo in {".", ".."} or not repo:
        raise FetchError("That repository name isn't valid.")
    return RepoRef(owner, repo, chosen)


def _download(url: str, max_bytes: int, timeout: float) -> bytes:
    import requests  # pinned via streamlit; imported lazily so the engine has no hard dependency

    try:
        with requests.get(
            url, stream=True, timeout=timeout, allow_redirects=False, headers={"User-Agent": "canary-scanner"}
        ) as resp:
            if resp.status_code == 404:
                raise FetchError("Repository or branch not found. Only public repositories can be scanned.")
            if resp.status_code in {301, 302, 307, 308}:
                raise FetchError(
                    "GitHub redirected this request (renamed repository?). Use the repository's current URL."
                )
            if resp.status_code == 429 or resp.status_code == 403:
                raise FetchError("GitHub is rate-limiting downloads right now. Try again in a minute.")
            if resp.status_code != 200:
                raise FetchError(f"GitHub answered with HTTP {resp.status_code}.")
            declared = int(resp.headers.get("Content-Length") or 0)
            if declared > max_bytes:
                raise FetchError(
                    f"This repository is too large to scan here ({declared / 1e6:.0f} MB > {max_bytes / 1e6:.0f} MB). Upload the folder you care about instead."
                )
            buf = io.BytesIO()
            for chunk in resp.iter_content(chunk_size=256 * 1024):
                buf.write(chunk)
                if buf.tell() > max_bytes:
                    raise FetchError(
                        f"This repository is too large to scan here (over {max_bytes / 1e6:.0f} MB). Upload the folder you care about instead."
                    )
            return buf.getvalue()
    except FetchError:
        raise
    except requests.Timeout:
        raise FetchError(f"Downloading from GitHub took longer than {timeout:.0f}s.") from None
    except requests.RequestException:
        raise FetchError("Couldn't reach GitHub. Check the URL and try again.") from None


def extract_sources(data: bytes, limits: Limits = DEFAULT_LIMITS) -> tuple[str | None, dict[str, str], int, list[str]]:
    """Read supported source files out of a GitHub tarball held in memory."""
    files: dict[str, str] = {}
    skipped = 0
    notes: list[str] = []
    total = 0
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")  # noqa: SIM115 - closed by `with tar` below
    except (tarfile.TarError, OSError, EOFError):
        raise FetchError("The download wasn't a valid archive.") from None
    sha = None
    with tar:
        try:
            for member in tar:
                if sha is None:
                    comment = tar.pax_headers.get("comment", "")
                    sha = comment if re.fullmatch(r"[0-9a-f]{40}", comment) else None
                if not member.isfile():  # skips dirs, symlinks, hardlinks, devices
                    continue
                parts = PurePosixPath(member.name).parts[1:]  # drop the "<repo>-<ref>/" prefix
                if not parts or any(p in {"..", ""} or p.startswith("/") for p in parts):
                    continue
                rel = "/".join(parts)
                if PurePosixPath(rel).suffix.lower() not in SUPPORTED_SUFFIXES:
                    continue
                if any(p in SKIP_DIRS for p in parts[:-1]) or rel.endswith((".min.js", ".bundle.js", ".d.ts")):
                    skipped += 1
                    continue
                if member.size > limits.max_file_chars * 4:
                    skipped += 1
                    continue
                if len(files) >= limits.max_files:
                    notes.append(f"Only the first {limits.max_files} source files were scanned.")
                    break
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                raw = fh.read(limits.max_file_chars * 4 + 1)
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    skipped += 1
                    continue
                if len(text) > limits.max_file_chars:
                    skipped += 1
                    continue
                if total + len(text) > limits.max_total_chars:
                    notes.append(f"Stopped reading at {limits.max_total_chars:,} characters of source.")
                    break
                total += len(text)
                files[rel] = text
        except (tarfile.TarError, OSError, EOFError):
            notes.append("The archive was cut short; scanning the files read so far.")
    if skipped:
        notes.append(f"Skipped {skipped} vendored, minified, binary or oversized files.")
    return sha, files, skipped, notes


def fetch_repo(
    url: str,
    ref: str | None = None,
    *,
    limits: Limits = DEFAULT_LIMITS,
    downloader: Callable[[str, int, float], bytes] = _download,
) -> RepoFiles:
    repo = parse_repo_url(url, ref)
    data = downloader(repo.tarball_url, MAX_DOWNLOAD_BYTES, TIMEOUT_S)
    sha, files, skipped, notes = extract_sources(data, limits)
    if not files:
        raise FetchError("No Python, JavaScript or TypeScript files were found in this repository.")
    return RepoFiles(repo, sha, files, skipped, notes)
