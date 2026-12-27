"""Bind a report to the measured code and fixtures. Do not copy host files into evidence."""

from hashlib import sha256
from pathlib import Path

from panicless.inputs import read_input
from panicless.stack.settings import fingerprint

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ("panicless", "tests", "examples", "packages", "bench", "docs")
FILES = (
    "pyproject.toml",
    "uv.lock",
    "README.md",
    "LICENSE",
    "CONTRIBUTING.md",
    "SECURITY.md",
    ".gitignore",
    ".python-version",
)
OPTIONAL = ("NOTICE", "CHANGELOG.md")
FILENAMES = {"Dockerfile", ".dockerignore", "Dockerfile.dockerignore"}
TYPES = {
    ".py",
    ".sh",
    ".mjs",
    ".js",
    ".html",
    ".css",
    ".toml",
    ".json",
    ".jsonl",
    ".yaml",
    ".xml",
    ".conf",
    ".template",
    ".in",
    ".txt",
    ".md",
}


def relevant(path):
    if not any(path.is_relative_to(folder) for folder in FOLDERS):
        return path.as_posix() in (*FILES, *OPTIONAL)
    if set(path.parts) & {"__pycache__", ".venv", ".pytest_cache", ".ruff_cache", "sessions"}:
        return False
    if path.name.startswith(".env"):
        return False
    return path.name in FILENAMES or path.suffix in TYPES


def manifest(root=ROOT):
    tree = {}

    def add(file):
        name = file.relative_to(root)
        if relevant(name) and not file.is_dir():
            if file.resolve() != file:
                raise ValueError("Unexpected source link")
            tree[name.as_posix()] = sha256(read_input(file, 8 * 1024 * 1024)).hexdigest()

    for name in FILES:
        add(root / name)
    for name in OPTIONAL:
        if (root / name).is_file():
            add(root / name)
    for folder in FOLDERS:
        base = root / folder
        if not base.is_dir() or base.is_symlink():
            raise ValueError("Expected a complete source distribution")
        for file in base.rglob("*"):
            add(file)
    return tree


def identity(root=ROOT):
    return fingerprint(manifest(root))
