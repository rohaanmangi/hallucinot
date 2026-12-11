import json
import os
import re
import shutil
import subprocess
import sys
import threading
import tomllib
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from app.analysis.contracts import FindingDraft
from app.analysis.redaction import redact_sensitive_text
from app.analysis.rules.python_ast import fingerprint_finding
from app.core.config import Settings

PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}$")
PINNED_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^]]+])?\s*==\s*([A-Za-z0-9_.+!-]+)\s*$"
)


@dataclass
class ToolResult:
    status: str
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    reason: str | None = None


def _tool_environment(home: Path) -> dict[str, str]:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    executable_dir = str(Path(sys.executable).parent)
    system_paths = [executable_dir, str(Path(system_root) / "System32")]
    env = {
        "PATH": os.pathsep.join(system_paths),
        "SYSTEMROOT": system_root,
        "WINDIR": system_root,
        "COMSPEC": os.environ.get("COMSPEC", str(Path(system_root) / "System32" / "cmd.exe")),
        "TEMP": str(home),
        "TMP": str(home),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "APPDATA": str(home),
        "LOCALAPPDATA": str(home),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_CACHE_DIR": "1",
        "SEMGREP_SEND_METRICS": "off",
        "NO_COLOR": "1",
        "CI": "1",
    }
    for key in ("PATHEXT",):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def run_bounded(
    command: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: int,
    output_limit: int,
) -> ToolResult:
    executable = shutil.which(command[0], path=env.get("PATH"))
    if executable is None:
        return ToolResult(status="unavailable", reason=f"{command[0]} is not installed.")
    args = [executable, *command[1:]]
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        process = subprocess.Popen(
            args,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            creationflags=creation_flags,
        )
    except OSError:
        return ToolResult(status="failed", reason=f"{command[0]} could not be started.")

    stdout = bytearray()
    stderr = bytearray()
    exceeded = threading.Event()

    def drain(stream, target: bytearray) -> None:
        while chunk := stream.read(64 * 1024):
            remaining = output_limit + 1 - len(target)
            if len(chunk) > remaining:
                target.extend(chunk[: max(remaining, 0)])
                exceeded.set()
                try:
                    process.kill()
                except OSError:
                    pass
                return
            target.extend(chunk)

    stdout_thread = threading.Thread(target=drain, args=(process.stdout, stdout), daemon=True)
    stderr_thread = threading.Thread(target=drain, args=(process.stderr, stderr), daemon=True)
    stdout_thread.start()
    stderr_thread.start()
    try:
        process.wait(timeout=timeout_seconds)
        status = "failed" if process.returncode not in {0, 1} else "completed"
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        status = "timed_out"
    stdout_thread.join(timeout=2)
    stderr_thread.join(timeout=2)
    if exceeded.is_set():
        status = "output_limited"
    return ToolResult(
        status=status,
        stdout=bytes(stdout).decode("utf-8", errors="replace"),
        stderr=bytes(stderr).decode("utf-8", errors="replace"),
        returncode=process.returncode,
        reason=("Output exceeded the configured limit." if exceeded.is_set() else None),
    )


def _tool_version(distribution: str) -> str | None:
    try:
        return version(distribution)
    except PackageNotFoundError:
        return None


def _relative_tool_path(raw_path: object, mirror: Path, root: Path) -> str | None:
    if not isinstance(raw_path, str):
        return None
    path = Path(raw_path)
    if not path.is_absolute():
        path = mirror / path
    try:
        return path.resolve().relative_to(mirror.resolve()).as_posix()
    except (OSError, ValueError):
        return None


def _evidence(root: Path, relative: str | None, line: int | None) -> str | None:
    if not relative or not line or line < 1:
        return None
    try:
        source = (root / relative).read_text(encoding="utf-8")
        source_line = redact_sensitive_text(source).splitlines()[line - 1]
    except (OSError, UnicodeDecodeError, IndexError):
        return None
    return "".join(char for char in source_line if char.isprintable() or char in "\t")[:800]


def _manifest_requirements(root: Path) -> tuple[list[str], list[str], str | None]:
    """Extract exact public-PyPI name/version pairs without resolving or installing packages."""
    package_versions: dict[str, str] = {}
    warnings: list[str] = []
    skipped_custom_sources = 0
    lock_path = root / "uv.lock"
    if lock_path.is_file() and lock_path.stat().st_size <= 10 * 1024 * 1024:
        try:
            lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
            for package in lock.get("package", []):
                name, package_version = package.get("name"), package.get("version")
                source = package.get("source", {})
                registry = source.get("registry") if isinstance(source, dict) else None
                if isinstance(source, dict) and source and registry is None:
                    skipped_custom_sources += 1
                    continue
                if registry is not None and not str(registry).rstrip("/").endswith(
                    "pypi.org/simple"
                ):
                    skipped_custom_sources += 1
                    continue
                if (
                    isinstance(name, str)
                    and PACKAGE_NAME.fullmatch(name)
                    and isinstance(package_version, str)
                    and re.fullmatch(r"[A-Za-z0-9_.+!-]+", package_version)
                ):
                    package_versions[name.casefold().replace("_", "-")] = package_version
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            warnings.append("The uv.lock file could not be parsed for dependency auditing.")
        if package_versions:
            if skipped_custom_sources:
                warnings.append(
                    "Dependencies from private, custom, or direct URL sources were excluded "
                    "from the public advisory lookup."
                )
            return (
                [f"{name}=={item}" for name, item in sorted(package_versions.items())],
                warnings,
                "uv.lock",
            )

    for candidate in sorted(root.glob("requirements*.txt")):
        if candidate.is_symlink() or candidate.stat().st_size > 2 * 1024 * 1024:
            continue
        try:
            lines = candidate.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        active_lines = [
            line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")
        ]
        if any(
            line.startswith(("-", "git+", "http://", "https://")) or " @ " in line
            for line in active_lines
        ):
            warnings.append(
                f"{candidate.name} contains index directives or direct URLs and was excluded "
                "from dependency auditing."
            )
            continue
        candidate_versions: dict[str, str] = {}
        unsupported = False
        for line in active_lines:
            match = PINNED_REQUIREMENT.fullmatch(line)
            if not match:
                unsupported = True
                break
            package_name = match.group(1).casefold().replace("_", "-")
            package_version = match.group(2)
            previous = candidate_versions.get(package_name)
            if previous is not None and previous != package_version:
                unsupported = True
                break
            candidate_versions[package_name] = package_version
        if unsupported:
            warnings.append(
                f"{candidate.name} includes dependency forms or conflicting pins that are "
                "not safely supported; the file was excluded from dependency auditing."
            )
            continue
        for package_name, package_version in candidate_versions.items():
            previous = package_versions.get(package_name)
            if previous is not None and previous != package_version:
                warnings.append(
                    f"Requirements variants declare conflicting pins for {package_name}; "
                    "the conflicting inputs were excluded from dependency auditing."
                )
                return [], warnings, None
            package_versions[package_name] = package_version
    if package_versions:
        return (
            [f"{name}=={item}" for name, item in sorted(package_versions.items())],
            warnings,
            "requirements*.txt",
        )
    if any(
        (root / name).exists() for name in ("pyproject.toml", "requirements.txt", "poetry.lock")
    ):
        warnings.append(
            "Dependency manifests were found, but no safely auditable exact public-PyPI pins "
            "were available."
        )
    return [], warnings, None


def _decode_json(result: ToolResult) -> object | None:
    if result.status not in {"completed", "failed"}:
        return None
    try:
        return json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError):
        return None


def _require_json(result: ToolResult, data: object | None) -> ToolResult:
    if data is None and result.status in {"completed", "failed"}:
        result.status = "failed"
        result.reason = "The analyzer did not return valid JSON."
    return result


def _tool_issue(
    category: str,
    rule_id: str,
    title: str,
    severity: str,
    confidence: str,
    classification: str,
    description: str,
    remediation: str,
    source_tool: str,
    relative: str | None,
    line: int | None,
    source_root: Path,
) -> FindingDraft:
    finding = FindingDraft(
        category=category,
        rule_id=rule_id[:120],
        title=title[:240],
        severity=severity if severity in {"critical", "high", "medium", "low", "info"} else "info",
        confidence=confidence if confidence in {"high", "medium", "low"} else "medium",
        classification=(
            classification
            if classification
            in {"detected_pattern", "potential_risk", "missing_check", "manual_review"}
            else "manual_review"
        ),
        description=description[:2000],
        remediation=remediation[:2000],
        file_path=relative[:1000] if relative else None,
        start_line=line,
        end_line=line,
        evidence=_evidence(source_root, relative, line),
        source_tool=source_tool[:80],
    )
    return FindingDraft(**{**finding.__dict__, "fingerprint": fingerprint_finding(finding)})


def run_ruff(
    mirror: Path, source_root: Path, settings: Settings, env: dict[str, str]
) -> tuple[list[FindingDraft], ToolResult]:
    result = run_bounded(
        [
            "ruff",
            "check",
            "--isolated",
            "--output-format=json",
            "--target-version=py311",
            "--select=E,F,W,I,UP,B",
            str(mirror),
        ],
        cwd=mirror.parent,
        env=env,
        timeout_seconds=settings.analyzer_timeout_seconds,
        output_limit=settings.analyzer_output_max_bytes,
    )
    data = _decode_json(result)
    result = _require_json(result, data)
    findings: list[FindingDraft] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            location = item.get("location", {})
            line = location.get("row") if isinstance(location, dict) else None
            relative = _relative_tool_path(item.get("filename"), mirror, source_root)
            code = str(item.get("code", "RUFF"))
            message = str(item.get("message", "Ruff reported a code-quality issue."))
            findings.append(
                _tool_issue(
                    "code_quality",
                    code,
                    message,
                    "low",
                    "high",
                    "detected_pattern",
                    message,
                    "Review the Ruff diagnostic and update the affected Python code.",
                    "ruff",
                    relative,
                    line if isinstance(line, int) else None,
                    source_root,
                )
            )
    return findings, result


def run_bandit(
    mirror: Path, source_root: Path, settings: Settings, env: dict[str, str]
) -> tuple[list[FindingDraft], ToolResult]:
    result = run_bounded(
        ["bandit", "--quiet", "--recursive", "--format", "json", "--exit-zero", str(mirror)],
        cwd=mirror.parent,
        env=env,
        timeout_seconds=settings.analyzer_timeout_seconds,
        output_limit=settings.analyzer_output_max_bytes,
    )
    data = _decode_json(result)
    result = _require_json(result, data)
    findings: list[FindingDraft] = []
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        for item in data["results"]:
            if not isinstance(item, dict):
                continue
            line = item.get("line_number")
            relative = _relative_tool_path(item.get("filename"), mirror, source_root)
            severity = str(item.get("issue_severity", "medium")).casefold()
            confidence = str(item.get("issue_confidence", "medium")).casefold()
            message = str(item.get("issue_text", "Bandit reported a security pattern."))
            findings.append(
                _tool_issue(
                    "security",
                    str(item.get("test_id", "bandit.unknown")),
                    str(item.get("test_name", "Bandit security pattern")),
                    severity,
                    confidence,
                    "detected_pattern",
                    message,
                    "Review the Bandit result and apply its documented remediation guidance.",
                    "bandit",
                    relative,
                    line if isinstance(line, int) else None,
                    source_root,
                )
            )
    return findings, result


def run_semgrep(
    mirror: Path, source_root: Path, settings: Settings, env: dict[str, str]
) -> tuple[list[FindingDraft], ToolResult]:
    rules = Path(__file__).parent / "rules" / "semgrep.yml"
    result = run_bounded(
        [
            "semgrep",
            "scan",
            "--config",
            str(rules),
            "--metrics=off",
            "--no-git-ignore",
            "--json",
            "--timeout",
            str(settings.analyzer_timeout_seconds),
            str(mirror),
        ],
        cwd=mirror.parent,
        env=env,
        timeout_seconds=settings.analyzer_timeout_seconds + 10,
        output_limit=settings.analyzer_output_max_bytes,
    )
    data = _decode_json(result)
    result = _require_json(result, data)
    findings: list[FindingDraft] = []
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        for item in data["results"]:
            if not isinstance(item, dict):
                continue
            extra = item.get("extra", {})
            metadata = extra.get("metadata", {}) if isinstance(extra, dict) else {}
            line = (
                item.get("start", {}).get("line") if isinstance(item.get("start"), dict) else None
            )
            relative = _relative_tool_path(item.get("path"), mirror, source_root)
            severity_map = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}
            raw_severity = (
                str(extra.get("severity", "WARNING")).upper()
                if isinstance(extra, dict)
                else "WARNING"
            )
            message = (
                str(extra.get("message", "Semgrep reported a source pattern."))
                if isinstance(extra, dict)
                else "Semgrep reported a source pattern."
            )
            category = (
                metadata.get("category", "security") if isinstance(metadata, dict) else "security"
            )
            classification = (
                metadata.get("classification", "potential_risk")
                if isinstance(metadata, dict)
                else "potential_risk"
            )
            findings.append(
                _tool_issue(
                    category,
                    str(item.get("check_id", "semgrep.unknown")),
                    message,
                    severity_map.get(raw_severity, "medium"),
                    "medium",
                    classification,
                    message,
                    "Review the matching source pattern and apply context-appropriate validation.",
                    "semgrep",
                    relative,
                    line if isinstance(line, int) else None,
                    source_root,
                )
            )
    return findings, result


def run_pip_audit(
    source_root: Path, settings: Settings, env: dict[str, str], work_dir: Path
) -> tuple[list[FindingDraft], ToolResult, int, list[str]]:
    requirements, manifest_warnings, manifest_path = _manifest_requirements(source_root)
    if not requirements:
        return (
            [],
            ToolResult(status="skipped", reason="No pinned public dependency set was found."),
            0,
            manifest_warnings,
        )
    requirement_file = work_dir / "audit-requirements.txt"
    requirement_file.write_text("\n".join(requirements) + "\n", encoding="utf-8")
    result = run_bounded(
        [
            "pip-audit",
            "--requirement",
            str(requirement_file),
            "--no-deps",
            "--disable-pip",
            "--vulnerability-service",
            "osv",
            "--timeout",
            "8",
            "--progress-spinner",
            "off",
            "--format",
            "json",
            "--desc",
            "off",
            "--aliases",
            "off",
        ],
        cwd=work_dir,
        env=env,
        timeout_seconds=min(settings.analyzer_timeout_seconds, 30),
        output_limit=settings.analyzer_output_max_bytes,
    )
    data = _decode_json(result)
    result = _require_json(result, data)
    findings: list[FindingDraft] = []
    if isinstance(data, dict) and isinstance(data.get("dependencies"), list):
        for dependency in data["dependencies"]:
            if not isinstance(dependency, dict):
                continue
            for vulnerability in dependency.get("vulns", []):
                if not isinstance(vulnerability, dict):
                    continue
                name = str(dependency.get("name", "package"))
                pinned = str(dependency.get("version", "unknown"))
                vulnerability_id = str(vulnerability.get("id", "OSV"))
                fixes = vulnerability.get("fix_versions", [])
                fix_text = (
                    ", ".join(str(item) for item in fixes[:5]) if isinstance(fixes, list) else ""
                )
                description = str(
                    vulnerability.get("description")
                    or f"{name} {pinned} matches {vulnerability_id}."
                )
                description = (
                    f"{description} pip-audit output did not provide a severity value; "
                    "severity is not inferred."
                )
                findings.append(
                    _tool_issue(
                        "security",
                        f"dependency.{vulnerability_id}",
                        f"Known vulnerability in {name} {pinned}",
                        "info",
                        "high",
                        "detected_pattern",
                        description,
                        f"Upgrade {name} to a fixed version when compatible. "
                        f"Suggested versions: {fix_text or 'review the advisory'}.",
                        "pip-audit",
                        manifest_path,
                        None,
                        source_root,
                    )
                )
    if manifest_warnings and result.status == "completed":
        result.status = "failed"
        result.reason = (
            "Some dependency inputs were excluded, so the audit does not cover every "
            "declared dependency."
        )
    return findings, result, len(requirements), manifest_warnings
