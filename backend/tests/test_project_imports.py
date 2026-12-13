import io
import stat
import urllib.error
import zipfile
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.database import get_session
from app.core.middleware import RequestBodyLimitMiddleware
from app.db.models.project import Project
from app.main import app
from app.projects.importers import (
    ImportRejected,
    _assert_public_github_host,
    _safe_archive_path,
    download_public_github_project,
    extract_python_project,
    remove_project_source,
    stage_project_archive,
    validate_github_url,
)


def make_zip(files: dict[str, bytes], compress: int = zipfile.ZIP_STORED) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=compress) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return output.getvalue()


@pytest.fixture
def settings(tmp_path):
    return Settings(
        database_url=SecretStr(
            "postgresql+psycopg://hallucinot:placeholder@127.0.0.1:5433/hallucinot"
        ),
        project_storage_root=tmp_path / "projects",
    )


def test_extracts_python_files_and_strips_github_archive_root(settings, tmp_path) -> None:
    archive = make_zip(
        {
            "demo-abc123/pyproject.toml": b"[project]\nname='demo'\n",
            "demo-abc123/src/demo.py": b"print('data only')\n",
            "demo-abc123/.git/config": b"ignored",
        }
    )
    destination = tmp_path / "source"
    destination.mkdir()

    name, count = extract_python_project(archive, destination, settings)

    assert name == "demo-abc123"
    assert count == 1
    assert (destination / "src" / "demo.py").read_bytes() == b"print('data only')\n"
    assert not (destination / ".git").exists()


@pytest.mark.parametrize(
    "entry_name",
    ["../escape.py", "folder/../../escape.py", "C:/escape.py", "folder//x.py"],
)
def test_rejects_unsafe_archive_paths(settings, tmp_path, entry_name: str) -> None:
    destination = tmp_path / "source"
    destination.mkdir()
    archive = make_zip({entry_name: b"print('unsafe')"})

    with pytest.raises(ImportRejected):
        extract_python_project(archive, destination, settings)

    assert not (tmp_path / "escape.py").exists()


def test_rejects_backslash_archive_path_directly() -> None:
    with pytest.raises(ImportRejected):
        _safe_archive_path("folder\\escape.py")


def test_rejects_symlinks(settings, tmp_path) -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        item = zipfile.ZipInfo("project/link.py")
        item.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(item, "target.py")
    destination = tmp_path / "source"
    destination.mkdir()

    with pytest.raises(ImportRejected, match="link or special"):
        extract_python_project(output.getvalue(), destination, settings)


@pytest.mark.parametrize(
    "unsafe_name", ["project/CON.py", "project/file.py:stream", "project/name. "]
)
def test_rejects_windows_special_or_nonportable_paths(unsafe_name: str) -> None:
    with pytest.raises(ImportRejected):
        _safe_archive_path(unsafe_name)


def test_rejects_duplicate_paths_case_insensitively(settings, tmp_path) -> None:
    archive = make_zip({"project/main.py": b"a", "PROJECT/MAIN.PY": b"b"})
    destination = tmp_path / "source"
    destination.mkdir()

    with pytest.raises(ImportRejected, match="duplicate"):
        extract_python_project(archive, destination, settings)


def test_rejects_excessive_compression_ratio(settings, tmp_path) -> None:
    archive = make_zip({"project/main.py": b"x" * 2_000_000}, zipfile.ZIP_DEFLATED)
    destination = tmp_path / "source"
    destination.mkdir()

    with pytest.raises(ImportRejected, match="compression ratio"):
        extract_python_project(archive, destination, settings)


def test_rejects_file_above_per_file_limit(settings, tmp_path) -> None:
    limited = settings.model_copy(update={"archive_max_file_bytes": 1024})
    destination = tmp_path / "source"
    destination.mkdir()

    with pytest.raises(ImportRejected, match="per-file size"):
        extract_python_project(make_zip({"main.py": b"x" * 1025}), destination, limited)


def test_rejects_oversized_entry_count_and_missing_python(settings, tmp_path) -> None:
    limited = settings.model_copy(update={"archive_max_entries": 2})
    destination = tmp_path / "source-a"
    destination.mkdir()
    with pytest.raises(ImportRejected, match="too many entries"):
        extract_python_project(
            make_zip({"a.py": b"", "b.py": b"", "c.py": b""}), destination, limited
        )

    destination = tmp_path / "source-b"
    destination.mkdir()
    with pytest.raises(ImportRejected, match="Python source"):
        extract_python_project(make_zip({"README.md": b"text"}), destination, settings)


def test_stages_and_removes_project_source(settings) -> None:
    archive = make_zip({"sample/main.py": b"x = 1\n"})
    project_id = uuid4()
    imported = stage_project_archive(
        archive,
        settings,
        project_id,
        "zip",
        "sample.zip",
        None,
    )
    source_dir = settings.project_storage_root / str(project_id)

    assert imported.name == "sample"
    assert imported.storage_key == str(project_id)
    assert (source_dir / "main.py").exists()
    remove_project_source(settings, imported.storage_key)
    assert not source_dir.exists()


def test_project_source_cleanup_rejects_path_traversal(settings, tmp_path) -> None:
    outside = tmp_path / "keep.txt"
    outside.write_text("keep", encoding="utf-8")
    remove_project_source(settings, "../outside/" + str(uuid4()))
    assert outside.read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/owner/repo",
        "https://github.com:443/owner/repo",
        "https://user@github.com/owner/repo",
        "https://github.com/owner/repo?ref=main",
        "https://github.com/owner/repo/issues",
        "https://127.0.0.1/owner/repo",
        "https://github.com/%2e%2e/repo",
    ],
)
def test_rejects_noncanonical_or_untrusted_github_urls(url: str) -> None:
    with pytest.raises(ImportRejected):
        validate_github_url(url)


def test_github_dns_check_rejects_private_addresses(monkeypatch) -> None:
    import app.projects.importers as importers

    monkeypatch.setattr(
        importers.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("10.0.0.8", 443))],
    )
    with pytest.raises(ImportRejected, match="non-public"):
        _assert_public_github_host("api.github.com")


@pytest.mark.parametrize(
    ("status_code", "headers", "message"),
    [
        (404, {}, "not found or is not publicly accessible"),
        (403, {"X-RateLimit-Remaining": "0"}, "rate limit was reached"),
        (429, {}, "rate limit was reached"),
        (503, {}, "temporarily unavailable"),
    ],
)
def test_github_import_reports_actionable_http_errors(
    monkeypatch, settings, status_code: int, headers: dict, message: str
) -> None:
    import app.projects.importers as importers

    class FailedOpener:
        def open(self, request, timeout):
            raise urllib.error.HTTPError(
                request.full_url, status_code, "synthetic response", headers, None
            )

    monkeypatch.setattr(importers, "_assert_public_github_host", lambda _host: None)
    monkeypatch.setattr(importers.urllib.request, "build_opener", lambda *args: FailedOpener())

    with pytest.raises(ImportRejected, match=message):
        download_public_github_project("https://github.com/example/project", settings)


def test_github_import_reports_timeout_without_network_details(monkeypatch, settings) -> None:
    import app.projects.importers as importers

    class TimedOutOpener:
        def open(self, request, timeout):
            raise urllib.error.URLError(TimeoutError("synthetic timeout"))

    monkeypatch.setattr(importers, "_assert_public_github_host", lambda _host: None)
    monkeypatch.setattr(importers.urllib.request, "build_opener", lambda *args: TimedOutOpener())

    with pytest.raises(ImportRejected, match="took too long to respond"):
        download_public_github_project("https://github.com/example/project", settings)


def test_github_import_handles_http_errors_without_headers(monkeypatch, settings) -> None:
    import app.projects.importers as importers

    class FailedOpener:
        def open(self, request, timeout):
            raise urllib.error.HTTPError(request.full_url, 503, "synthetic response", None, None)

    monkeypatch.setattr(importers, "_assert_public_github_host", lambda _host: None)
    monkeypatch.setattr(importers.urllib.request, "build_opener", lambda *args: FailedOpener())

    with pytest.raises(ImportRejected, match="temporarily unavailable"):
        download_public_github_project("https://github.com/example/project", settings)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://github.com/acme/agent-demo",
            ("acme", "agent-demo", "https://github.com/acme/agent-demo"),
        ),
        (
            "https://github.com/acme/agent-demo.git/",
            ("acme", "agent-demo", "https://github.com/acme/agent-demo"),
        ),
    ],
)
def test_accepts_canonical_github_repository_urls(url: str, expected: tuple[str, str, str]) -> None:
    assert validate_github_url(url) == expected


def test_zip_import_api_persists_project_and_returns_no_server_path(tmp_path) -> None:
    from fastapi.testclient import TestClient

    class FakeSession:
        project: Project | None = None

        def add(self, project: Project) -> None:
            self.project = project

        async def commit(self) -> None:
            assert self.project is not None
            self.project.created_at = datetime.now(UTC)
            self.project.updated_at = self.project.created_at

        async def refresh(self, project: Project) -> None:
            assert project.id is not None

        async def rollback(self) -> None:
            return None

    fake_session = FakeSession()

    async def session_override():
        yield fake_session

    app.dependency_overrides[get_session] = session_override
    try:
        with TestClient(app) as client:
            client.app.state.settings = client.app.state.settings.model_copy(
                update={"project_storage_root": tmp_path / "project-storage"}
            )
            response = client.post(
                "/api/v1/projects/import/zip",
                files={
                    "file": ("demo.zip", make_zip({"demo/main.py": b"x = 1"}), "application/zip")
                },
            )
        assert response.status_code == 201
        payload = response.json()
        assert payload["name"] == "demo"
        assert payload["source_available"] is True
        assert str(tmp_path) not in response.text
        assert fake_session.project is not None
        assert (tmp_path / "project-storage" / str(fake_session.project.id) / "main.py").exists()
    finally:
        app.dependency_overrides.clear()


def test_bad_github_import_is_rejected_by_api() -> None:
    from fastapi.testclient import TestClient

    class UnusedSession:
        async def commit(self) -> None:
            raise AssertionError("invalid GitHub URLs must fail before persistence")

    async def session_override():
        yield UnusedSession()

    app.dependency_overrides[get_session] = session_override
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/projects/import/github", json={"url": "http://127.0.0.1/private/repo"}
            )
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"


def test_request_body_middleware_rejects_chunked_oversize_upload() -> None:
    from asyncio import run

    sent = []
    messages = iter([{"type": "http.request", "body": b"123456", "more_body": False}])

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    async def downstream(scope, receive, send):
        await receive()

    middleware = RequestBodyLimitMiddleware(downstream, max_bytes=5)
    scope = {"type": "http", "path": "/api/v1/projects/import/zip", "headers": []}
    run(middleware(scope, receive, send))

    assert sent[0]["status"] == 413
    assert b"upload_too_large" in sent[1]["body"]
