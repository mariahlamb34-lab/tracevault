"""Minimal zero-dependency PEP 517 + PEP 660 build backend using Python stdlib only."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import tarfile
import zipfile
from pathlib import Path
from typing import Any

NAME = "tracevault"
VERSION = "0.2.0"
SUMMARY = (
    "Zero-dependency SQLite FTS5 JSONL log indexer, boundary-fact pinner "
    "& compaction auditor for autonomous agents"
)
REQUIRES_PYTHON = ">=3.10"
ENTRY_SCRIPT = "tracevault = tracevault.cli:main"


def _root() -> Path:
    return Path(__file__).resolve().parent


def _dist_info_dir() -> str:
    return f"{NAME}-{VERSION}.dist-info"


def _wheel_filename() -> str:
    return f"{NAME}-{VERSION}-py3-none-any.whl"


def _metadata_bytes(root: Path) -> bytes:
    readme_path = root / "README.md"
    readme = readme_path.read_text(encoding="utf-8") if readme_path.exists() else ""
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {NAME}",
        f"Version: {VERSION}",
        f"Summary: {SUMMARY}",
        "Author: neonlive",
        "Author-email: neonlive@neonlive.surge.sh",
        "License: MIT",
        f"Requires-Python: {REQUIRES_PYTHON}",
        "Description-Content-Type: text/markdown",
        "",
        readme,
    ]
    return "\n".join(lines).encode("utf-8")


def _wheel_bytes() -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: tracevault._pep517\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("utf-8")


def _entry_points_bytes() -> bytes:
    return f"[console_scripts]\n{ENTRY_SCRIPT}\n".encode("utf-8")


def _record_entry(arcname: str, data: bytes) -> tuple[str, str, str]:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return (arcname, f"sha256={digest}", str(len(data)))


def _write_wheel(wheel_directory: str, editable: bool) -> str:
    root = _root()
    src_dir = root / "src"
    dist_info = _dist_info_dir()
    wheel_name = _wheel_filename()
    wheel_path = Path(wheel_directory) / wheel_name

    files: list[tuple[str, bytes]] = []
    if editable:
        pth_content = (str(src_dir.resolve()) + "\n").encode("utf-8")
        files.append((f"{NAME}.pth", pth_content))
    else:
        pkg_dir = src_dir / NAME
        for path in sorted(pkg_dir.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and not path.name.endswith(".pyc"):
                rel = path.relative_to(src_dir).as_posix()
                files.append((rel, path.read_bytes()))

    license_path = root / "LICENSE"
    if license_path.exists():
        files.append((f"{dist_info}/LICENSE", license_path.read_bytes()))
    files.append((f"{dist_info}/METADATA", _metadata_bytes(root)))
    files.append((f"{dist_info}/WHEEL", _wheel_bytes()))
    files.append((f"{dist_info}/entry_points.txt", _entry_points_bytes()))

    record_buf = io.StringIO()
    writer = csv.writer(record_buf, lineterminator="\n")
    for arcname, data in files:
        writer.writerow(_record_entry(arcname, data))
    record_arc = f"{dist_info}/RECORD"
    writer.writerow((record_arc, "", ""))
    files.append((record_arc, record_buf.getvalue().encode("utf-8")))

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in files:
            info = zipfile.ZipInfo(arcname, date_time=(2026, 12, 7, 0, 0, 0))
            info.external_attr = 0o644 << 16
            zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)

    return wheel_name


def get_requires_for_build_wheel(config_settings: dict[str, Any] | None = None) -> list[str]:
    return []


def get_requires_for_build_editable(config_settings: dict[str, Any] | None = None) -> list[str]:
    return []


def get_requires_for_build_sdist(config_settings: dict[str, Any] | None = None) -> list[str]:
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str, config_settings: dict[str, Any] | None = None
) -> str:
    root = _root()
    dist_info = Path(metadata_directory) / _dist_info_dir()
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_bytes(_metadata_bytes(root))
    (dist_info / "WHEEL").write_bytes(_wheel_bytes())
    (dist_info / "entry_points.txt").write_bytes(_entry_points_bytes())
    return dist_info.name


prepare_metadata_for_build_editable = prepare_metadata_for_build_wheel


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    return _write_wheel(wheel_directory, editable=False)


def build_editable(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    return _write_wheel(wheel_directory, editable=True)


def build_sdist(sdist_directory: str, config_settings: dict[str, Any] | None = None) -> str:
    root = _root()
    base = f"{NAME}-{VERSION}"
    sdist_name = f"{base}.tar.gz"
    sdist_path = Path(sdist_directory) / sdist_name

    include_files = ["pyproject.toml", "_pep517.py", "README.md", "LICENSE"]
    with tarfile.open(sdist_path, "w:gz") as tf:
        for rel_name in include_files:
            fp = root / rel_name
            if fp.exists():
                tf.add(fp, arcname=f"{base}/{rel_name}")
        for folder in ("src", "tests"):
            d = root / folder
            if d.exists():
                for fp in sorted(d.rglob("*")):
                    if fp.is_file() and "__pycache__" not in fp.parts and not fp.name.endswith(".pyc"):
                        rel = fp.relative_to(root).as_posix()
                        tf.add(fp, arcname=f"{base}/{rel}")
        pkg_info = _metadata_bytes(root)
        ti = tarfile.TarInfo(name=f"{base}/PKG-INFO")
        ti.size = len(pkg_info)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(pkg_info))

    return sdist_name
