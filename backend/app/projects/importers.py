import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO
from uuid import UUID

from app.core.config import Settings

IGNORED_PARTS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    "dist",
    "build",
    "site-packages",
}
GITHUB_HOSTS = {"api.github.com", "codeload.github.com"}
GITHUB_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


class ImportRejected(ValueError):
    """Raised when an imported repository violates safe intake rules."""


@dataclass(frozen=True)
class ImportedSource:
    name: str
    source_type: str
    source_reference: str
    source_revision: str | None
    fingerprint: str
    storage_key: str


def sanitize_project_name(value: str, fallback: str = "Python project") -> str:
    leaf = value.replace("\\", "/").split("/")[-1]
    leaf = re.sub(r"\.(zip|git)$", "", leaf, flags=re.IGNORECASE)
    cleaned = " ".join(re.sub(r"[^A-Za-z0-9._ -]", " ", leaf).split())
    return cleaned[:120] or fallback


def _safe_archive_path(raw_name: str) -> PurePosixPath:
    if not raw_name or "\\" in raw_name or "\x00" in raw_name:
        raise ImportRejected("Archive contains an invalid path.")
    raw_parts = raw_name.rstrip("/").split("/")
    path = PurePosixPath(raw_name)
    if not path.parts or path.is_absolute() or any(part in {"", ".", ".."} for part in raw_parts):
        raise ImportRejected("Archive contains an unsafe path.")
    reserved = {"CON", "PRN", "AUX", "NUL"} | {
        f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
    }
    for part in path.parts:
        normalized = unicodedata.normalize("NFKC", part)
        if (
            any(char in normalized for char in '<>:"|?*')
            or normalized.endswith((".", " "))
            or normalized.split(".", maxsplit=1)[0].upper() in reserved
        ):
            raise ImportRejected("Archive contains a path that is not portable or safe.")
    if path.parts and path.parts[0].startswith("~"):
        raise ImportRejected("Archive contains an unsafe path.")
    return path


def _archive_root(entries: list[zipfile.ZipInfo]) -> str | None:
    file_paths = [PurePosixPath(item.filename).parts for item in entries if not item.is_dir()]
    if not file_paths or not all(len(parts) > 1 for parts in file_paths):
        return None
    first = file_paths[0][0]
    return first if all(parts[0] == first for parts in file_paths) else None


def extract_python_project(
    archive_data: bytes,
    destination: Path,
    settings: Settings,
) -> tuple[str, int]:
    if len(archive_data) > settings.zip_max_bytes:
        raise ImportRejected("The compressed archive exceeds the upload size limit.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_data))
    except (zipfile.BadZipFile, OSError):
        raise ImportRejected("The upload is not a valid ZIP archive.") from None

    with archive:
        entries = archive.infolist()
        if not entries or len(entries) > settings.archive_max_entries:
            raise ImportRejected("The archive is empty or contains too many entries.")

        total_size = 0
        seen: set[str] = set()
        checked: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
        for item in entries:
            path = _safe_archive_path(item.filename.rstrip("/"))
            folded = path.as_posix().casefold()
            if folded in seen:
                raise ImportRejected("Archive contains duplicate paths.")
            seen.add(folded)
            if item.flag_bits & 0x1:
                raise ImportRejected("Encrypted ZIP entries are not supported.")
            if item.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                raise ImportRejected("Archive uses an unsupported compression method.")

            mode = item.external_attr >> 16
            file_type = stat.S_IFMT(mode)
            if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                raise ImportRejected("Archive contains a link or special file.")
            if item.is_dir():
                checked.append((item, path))
                continue
            if item.file_size > settings.archive_max_file_bytes:
                raise ImportRejected("An archive file exceeds the per-file size limit.")
            total_size += item.file_size
            if total_size > settings.archive_max_unpacked_bytes:
                raise ImportRejected("Expanded archive content exceeds the size limit.")
            if item.file_size and not item.compress_size:
                raise ImportRejected("Archive contains suspicious compression metadata.")
            if item.compress_size and item.file_size / item.compress_size > 1000:
                raise ImportRejected("Archive contains an excessive compression ratio.")
            checked.append((item, path))

        root = _archive_root([item for item, _ in checked])
        python_files = 0
        written_bytes = 0
        for item, raw_path in checked:
            parts = raw_path.parts[1:] if root and raw_path.parts[0] == root else raw_path.parts
            if not parts:
                continue
            if any(part.casefold() in IGNORED_PARTS for part in parts):
                continue
            target = destination.joinpath(*parts)
            try:
                target.resolve().relative_to(destination.resolve())
            except ValueError:
                raise ImportRejected("Archive path escaped the project workspace.") from None
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            count = 0
            with archive.open(item, "r") as source, target.open("xb") as output:
                while chunk := source.read(64 * 1024):
                    count += len(chunk)
                    written_bytes += len(chunk)
                    if count > settings.archive_max_file_bytes:
                        raise ImportRejected("An archive file expanded beyond its declared size.")
                    if written_bytes > settings.archive_max_unpacked_bytes:
                        raise ImportRejected("Expanded archive content exceeds the size limit.")
                    output.write(chunk)
            if target.suffix.casefold() == ".py":
                python_files += 1

        if python_files == 0:
            raise ImportRejected("The archive does not contain any Python source files.")
        return sanitize_project_name(root or destination.name), python_files


def validate_github_url(value: str) -> tuple[str, str, str]:
    try:
        parsed = urllib.parse.urlsplit(value.strip())
    except ValueError:
        raise ImportRejected("Enter a public GitHub repository URL.") from None
    if (
        parsed.scheme != "https"
        or parsed.netloc.casefold() != "github.com"
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or "%" in parsed.path
    ):
        raise ImportRejected(
            "Only canonical public https://github.com/owner/repo URLs are accepted."
        )
    pieces = [part for part in parsed.path.split("/") if part]
    if len(pieces) != 2:
        raise ImportRejected("Enter a GitHub repository URL with an owner and repository name.")
    owner, repo = pieces
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not GITHUB_NAME.fullmatch(owner) or not GITHUB_NAME.fullmatch(repo):
        raise ImportRejected("The GitHub owner or repository name is invalid.")
    if owner in {".", ".."} or repo in {".", ".."}:
        raise ImportRejected("The GitHub owner or repository name is invalid.")
    return owner, repo, f"https://github.com/{owner}/{repo}"


def _assert_public_github_host(host: str) -> None:
    if host not in GITHUB_HOSTS:
        raise ImportRejected("GitHub redirected to a host that is not allowed.")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError:
        raise ImportRejected("GitHub could not be reached.") from None
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ImportRejected("GitHub resolved to a non-public network address.")


class _SafeGitHubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        parsed = urllib.parse.urlsplit(new_url)
        if parsed.scheme != "https" or parsed.hostname not in GITHUB_HOSTS:
            raise ImportRejected("GitHub redirected to a host that is not allowed.")
        if parsed.port not in {None, 443} or parsed.username or parsed.password:
            raise ImportRejected("GitHub returned an invalid archive redirect.")
        _assert_public_github_host(parsed.hostname)
        return super().redirect_request(request, response, code, message, headers, new_url)


def _read_limited(response: BinaryIO, limit: int) -> bytes:
    length = response.headers.get("Content-Length")
    if length and int(length) > limit:
        raise ImportRejected("The GitHub archive exceeds the download size limit.")
    result = bytearray()
    while chunk := response.read(min(64 * 1024, limit + 1 - len(result))):
        result.extend(chunk)
        if len(result) > limit:
            raise ImportRejected("The GitHub response exceeds the download size limit.")
    return bytes(result)


def download_public_github_project(url: str, settings: Settings) -> tuple[bytes, str, str, str]:
    owner, repo, canonical_url = validate_github_url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SafeGitHubRedirect())

    def get(url: str, limit: int) -> bytes:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname not in GITHUB_HOSTS:
            raise ImportRejected("GitHub returned an invalid URL.")
        _assert_public_github_host(parsed.hostname)
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "HalluciNot-Code-Auditor/0.1",
                "Accept": "application/vnd.github+json",
            },
        )
        try:
            with opener.open(request, timeout=settings.github_timeout_seconds) as response:
                return _read_limited(response, limit)
        except ImportRejected:
            raise
        except urllib.error.HTTPError as error:
            status_code = error.code
            headers = error.headers or {}
            rate_limited = (
                status_code == 429
                or headers.get("X-RateLimit-Remaining") == "0"
                or headers.get("Retry-After") is not None
            )
            error.close()
            if status_code == 404:
                raise ImportRejected(
                    "This repository was not found or is not publicly accessible. "
                    "Check the URL and make sure the repository is public."
                ) from None
            if status_code in {401, 403} and not rate_limited:
                raise ImportRejected(
                    "GitHub could not access this repository. Confirm that its URL is correct "
                    "and that it is public."
                ) from None
            if status_code in {403, 429}:
                raise ImportRejected(
                    "GitHub's unauthenticated API rate limit was reached. "
                    "Wait a while, then try again."
                ) from None
            if status_code in {408, 504}:
                raise ImportRejected(
                    "GitHub took too long to respond. Check your connection and try again."
                ) from None
            if status_code >= 500:
                raise ImportRejected(
                    "GitHub is temporarily unavailable. Try importing the repository again later."
                ) from None
            raise ImportRejected(
                "GitHub rejected the repository request. Check the URL and try again."
            ) from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, (TimeoutError, socket.timeout)):
                raise ImportRejected(
                    "GitHub took too long to respond. Check your connection and try again."
                ) from None
            raise ImportRejected(
                "Could not connect to GitHub. Check your connection and try again."
            ) from None
        except TimeoutError:
            raise ImportRejected(
                "GitHub took too long to respond. Check your connection and try again."
            ) from None
        except (OSError, ValueError):
            raise ImportRejected("The public GitHub repository could not be downloaded.") from None

    api_root = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        metadata = json.loads(get(api_root, 1024 * 1024))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ImportRejected("GitHub returned invalid repository metadata.") from None
    if not isinstance(metadata, dict) or metadata.get("private") is not False:
        raise ImportRejected("Only public GitHub repositories are supported.")
    default_branch = metadata.get("default_branch")
    if not isinstance(default_branch, str) or not default_branch:
        raise ImportRejected("GitHub did not provide a repository branch.")
    commit_endpoint = f"{api_root}/commits/{urllib.parse.quote(default_branch, safe='')}"
    try:
        commit_data = json.loads(get(commit_endpoint, 1024 * 1024))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ImportRejected("GitHub returned invalid commit metadata.") from None
    commit = commit_data.get("sha") if isinstance(commit_data, dict) else None
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-fA-F]{40,64}", commit):
        raise ImportRejected("GitHub did not provide a valid commit identifier.")
    archive = get(f"{api_root}/zipball/{commit}", settings.zip_max_bytes)
    return archive, canonical_url, commit, sanitize_project_name(str(metadata.get("name", repo)))


def stage_project_archive(
    archive_data: bytes,
    settings: Settings,
    project_id: UUID,
    source_type: str,
    source_reference: str,
    source_revision: str | None,
    requested_name: str | None = None,
) -> ImportedSource:
    root = settings.project_storage_root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    final_path = (root / str(project_id)).resolve()
    try:
        final_path.relative_to(root)
    except ValueError:
        raise ImportRejected("Project storage path is invalid.") from None
    if final_path.exists():
        raise ImportRejected("Project storage already exists.")

    digest = hashlib.sha256(archive_data).hexdigest()
    with tempfile.TemporaryDirectory(prefix="hallucinot-import-", dir=root) as temporary:
        temp_root = Path(temporary)
        source_path = temp_root / "source"
        source_path.mkdir()
        inferred_name, _ = extract_python_project(archive_data, source_path, settings)
        chosen_name = sanitize_project_name(requested_name or inferred_name)
        os.replace(source_path, final_path)
    return ImportedSource(
        name=chosen_name,
        source_type=source_type,
        source_reference=source_reference,
        source_revision=source_revision,
        fingerprint=digest,
        storage_key=str(project_id),
    )


def remove_project_source(settings: Settings, storage_key: str | None) -> None:
    if not storage_key or not re.fullmatch(r"[0-9a-fA-F-]{36}", storage_key):
        return
    root = settings.project_storage_root.resolve()
    target = (root / storage_key).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return
    shutil.rmtree(target, ignore_errors=True)


def project_source_directory(settings: Settings, storage_key: str | None) -> Path | None:
    if not storage_key or not re.fullmatch(r"[0-9a-fA-F-]{36}", storage_key):
        return None
    root = settings.project_storage_root.resolve()
    target = (root / storage_key).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return None
    return target if target.is_dir() else None
