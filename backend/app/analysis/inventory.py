import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings
from app.projects.importers import IGNORED_PARTS

MAX_MANIFEST_BYTES = 2 * 1024 * 1024
FRAMEWORK_MARKERS = {
    "langgraph": re.compile(r"\blanggraph\b", re.IGNORECASE),
    "crewai": re.compile(r"\bcrewai\b", re.IGNORECASE),
    "autogen": re.compile(r"\bautogen(?:-agentchat)?\b", re.IGNORECASE),
}
AGENT_MARKER = re.compile(r"\b(agent|tool|llm|language model)\b", re.IGNORECASE)


@dataclass
class SourceInventory:
    python_paths: list[Path]
    relative_paths: list[str]
    python_file_count: int
    source_bytes: int
    test_files: list[str]
    test_functions: int
    test_names: list[str]
    assertions: int
    frameworks: list[str]
    warnings: list[str]


def inventory_project(source_root: Path, settings: Settings) -> SourceInventory:
    source_root = source_root.resolve(strict=True)
    candidates: list[Path] = []
    warnings: list[str] = []
    python_file_count = 0
    skipped_symlinks = 0
    skipped_symlink_directories = 0
    oversized_files = 0
    for current, directory_names, file_names in os.walk(source_root, followlinks=False):
        retained_directories = []
        for name in directory_names:
            if name.casefold() in IGNORED_PARTS:
                continue
            if (Path(current) / name).is_symlink():
                skipped_symlink_directories += 1
                continue
            retained_directories.append(name)
        directory_names[:] = sorted(retained_directories)
        for filename in sorted(file_names):
            path = Path(current) / filename
            if path.suffix.casefold() != ".py":
                continue
            if path.is_symlink():
                skipped_symlinks += 1
                continue
            python_file_count += 1
            try:
                path.resolve(strict=True).relative_to(source_root)
                if path.stat().st_size > settings.archive_max_file_bytes:
                    oversized_files += 1
                    continue
                candidates.append(path)
            except (OSError, ValueError):
                warnings.append("Some Python files could not be inspected and were skipped.")
                continue

    if skipped_symlinks:
        warnings.append("Symlinked Python files were skipped for safety.")
    if skipped_symlink_directories:
        warnings.append("Symlinked directories were skipped for safety.")
    if oversized_files:
        warnings.append(
            f"{oversized_files} Python file(s) exceeded the per-file size limit and were skipped."
        )
    if len(candidates) > settings.max_scan_python_files:
        candidates = candidates[: settings.max_scan_python_files]
        warnings.append(
            f"Only the first {settings.max_scan_python_files} Python files were analyzed; "
            "the project file limit was reached."
        )

    selected: list[Path] = []
    relative_paths: list[str] = []
    total_bytes = 0
    test_files: list[str] = []
    test_functions = 0
    test_names: list[str] = []
    assertions = 0
    framework_hits: set[str] = set()
    has_agent_marker = False

    for path in candidates:
        try:
            content = path.read_bytes()
        except OSError:
            warnings.append("Some source files could not be read and were skipped.")
            continue
        if total_bytes + len(content) > settings.max_scan_source_bytes:
            warnings.append(
                "The source-byte limit was reached; remaining Python files were skipped."
            )
            break
        try:
            source_text = content.decode("utf-8")
        except UnicodeDecodeError:
            warnings.append("Some Python files were not valid UTF-8 and were skipped.")
            continue
        total_bytes += len(content)
        selected.append(path)
        relative = path.relative_to(source_root).as_posix()
        relative_paths.append(relative)

        for framework, marker in FRAMEWORK_MARKERS.items():
            if marker.search(source_text):
                framework_hits.add(framework)
        has_agent_marker = has_agent_marker or bool(AGENT_MARKER.search(source_text))

        if path.name.startswith("test_") or path.name.endswith("_test.py"):
            test_files.append(relative)
            try:
                tree = ast.parse(source_text, filename=relative)
            except SyntaxError:
                continue
            discovered_tests = [
                node.name
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name.startswith("test_")
            ]
            test_names.extend(discovered_tests)
            test_functions += len(discovered_tests)
            assertions += sum(isinstance(node, ast.Assert) for node in ast.walk(tree))

    for relative_manifest in (
        "pyproject.toml",
        "uv.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "poetry.lock",
    ):
        manifest = source_root / relative_manifest
        if not manifest.is_file() or manifest.is_symlink():
            continue
        try:
            if manifest.stat().st_size > MAX_MANIFEST_BYTES:
                continue
            manifest_text = manifest.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for framework, marker in FRAMEWORK_MARKERS.items():
            if marker.search(manifest_text):
                framework_hits.add(framework)

    if not framework_hits and has_agent_marker:
        framework_hits.add("custom_python")
    return SourceInventory(
        python_paths=selected,
        relative_paths=relative_paths,
        python_file_count=python_file_count,
        source_bytes=total_bytes,
        test_files=test_files,
        test_functions=test_functions,
        test_names=test_names,
        assertions=assertions,
        frameworks=sorted(framework_hits),
        warnings=sorted(set(warnings)),
    )
