"""Public-repo fetcher: URL validation, safe in-memory extraction, download limits. No network."""

from __future__ import annotations

import io
import tarfile

import pytest

from secure_review.engine import github
from secure_review.engine.github import FetchError, extract_sources, fetch_repo, parse_repo_url
from secure_review.engine.scanner import Limits

SHA = "46f585d325af9fa8cd4187f30cca684c82e9bafb"


def make_tar(entries: list[tuple[str, bytes | None, str]], sha: str | None = SHA) -> bytes:
    """entries: (name, data, kind) with kind in file|symlink|dir."""
    buf = io.BytesIO()
    with tarfile.open(
        fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": sha} if sha else {}
    ) as tar:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data or b"")
                tar.addfile(info, io.BytesIO(data or b""))
    return buf.getvalue()


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/OWASP/NodeGoat", ("OWASP", "NodeGoat", "HEAD")),
        ("github.com/OWASP/NodeGoat/tree/master", ("OWASP", "NodeGoat", "master")),
        ("OWASP/NodeGoat", ("OWASP", "NodeGoat", "HEAD")),
        ("https://github.com/a/b.git", ("a", "b", "HEAD")),
        ("https://github.com/a/b?tab=readme#top", ("a", "b", "HEAD")),
        ("https://github.com/a/b/tree/feature/x-1", ("a", "b", "feature/x-1")),
    ],
)
def test_parse_valid_urls(url: str, expected: tuple[str, str, str]) -> None:
    r = parse_repo_url(url)
    assert (r.owner, r.repo, r.ref) == expected
    assert r.tarball_url.startswith("https://codeload.github.com/")


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/a/b",
        "https://github.com.evil.example/a/b",
        "https://github.com/a",
        "https://github.com/a/b/tree/../../x",
        "https://github.com/../b",
        "http://169.254.169.254/latest",
        "file:///etc/passwd",
        "",
    ],
)
def test_parse_rejects_anything_else(url: str) -> None:
    with pytest.raises(FetchError):
        parse_repo_url(url)


def test_ref_argument_is_validated() -> None:
    with pytest.raises(FetchError):
        parse_repo_url("a/b", "../../etc")


def test_extract_keeps_sources_and_skips_dangerous_entries() -> None:
    data = make_tar(
        [
            ("repo-main/", None, "dir"),
            ("repo-main/app.py", b"x = 1\n", "file"),
            ("repo-main/src/a.ts", b"let a = 1;\n", "file"),
            ("repo-main/link.py", None, "symlink"),
            ("repo-main/../escape.py", b"x = 2\n", "file"),
            ("repo-main/node_modules/lib/index.js", b"x\n", "file"),
            ("repo-main/dist/app.min.js", b"x\n", "file"),
            ("repo-main/README.md", b"# hi\n", "file"),
            ("repo-main/bin.py", b"\xff\xfe\x00", "file"),
        ]
    )
    sha, files, skipped, notes = extract_sources(data)
    assert sha == SHA
    assert set(files) == {"app.py", "src/a.ts"}
    assert skipped >= 2 and notes


def test_extract_respects_file_and_size_limits() -> None:
    entries = [(f"r/m{i}.py", b"x = 1\n", "file") for i in range(10)] + [("r/big.py", b"x" * 500, "file")]
    _, files, _, notes = extract_sources(make_tar(entries), Limits(max_files=4, max_file_chars=100))
    assert len(files) == 4 and any("first 4" in n for n in notes)


def test_extract_rejects_garbage() -> None:
    with pytest.raises(FetchError, match="valid archive"):
        extract_sources(b"not a tarball")


def test_fetch_repo_with_fake_downloader() -> None:
    data = make_tar([("r/app.py", b"import pickle\npickle.loads(x)\n", "file")])
    seen = {}

    def fake(url: str, max_bytes: int, timeout: float) -> bytes:
        seen["url"] = url
        return data

    repo = fetch_repo("https://github.com/acme/shop/tree/v1.2", downloader=fake)
    assert seen["url"] == "https://codeload.github.com/acme/shop/tar.gz/v1.2"
    assert repo.sha == SHA and list(repo.files) == ["app.py"]


def test_fetch_repo_without_sources_is_an_error() -> None:
    data = make_tar([("r/README.md", b"# hi", "file")])
    with pytest.raises(FetchError, match="No Python"):
        fetch_repo("a/b", downloader=lambda *a: data)


class FakeResponse:
    def __init__(self, status: int, chunks: list[bytes], length: int | None = None) -> None:
        self.status_code = status
        self.chunks = chunks
        self.headers = {"Content-Length": str(length)} if length else {}

    def iter_content(self, chunk_size: int):
        yield from self.chunks

    def __enter__(self):
        return self

    def __exit__(self, *a) -> None:
        return None


@pytest.fixture
def fake_get(monkeypatch):
    requests = pytest.importorskip("requests")
    calls = {}

    def install(resp=None, exc=None):
        def get(url, **kw):
            calls.update(kw, url=url)
            if exc:
                raise exc
            return resp

        monkeypatch.setattr(requests, "get", get)
        return calls

    return install


def test_download_streams_and_caps_size(fake_get) -> None:
    fake_get(FakeResponse(200, [b"x" * 600, b"x" * 600]))
    with pytest.raises(FetchError, match="too large"):
        github._download("https://codeload.github.com/a/b/tar.gz/HEAD", 1000, 5)


def test_download_rejects_declared_oversize_before_reading(fake_get) -> None:
    fake_get(FakeResponse(200, [], length=10**9))
    with pytest.raises(FetchError, match="too large"):
        github._download("u", 1000, 5)


@pytest.mark.parametrize(
    ("status", "msg"), [(404, "not found"), (302, "redirected"), (429, "rate-limiting"), (500, "HTTP 500")]
)
def test_download_status_messages(fake_get, status: int, msg: str) -> None:
    fake_get(FakeResponse(status, []))
    with pytest.raises(FetchError, match=msg):
        github._download("u", 1000, 5)


def test_download_timeout_and_no_redirects(fake_get) -> None:
    import requests

    calls = fake_get(exc=requests.Timeout())
    with pytest.raises(FetchError, match="longer than 5s"):
        github._download("u", 1000, 5)
    assert calls["allow_redirects"] is False and calls["timeout"] == 5 and calls["stream"] is True
