from __future__ import annotations

import os
import posixpath
import struct
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_ARCHIVE_BYTES = 20_000_000
MAX_ARCHIVE_MEMBERS = 5000
_VSIX_CHUNK_BYTES = 65_536
TEXT_SUFFIXES = {
    ".cfg", ".cjs", ".json", ".md", ".mjs", ".ps1", ".py", ".sh", ".toml", ".txt", ".yaml", ".yml", ".js", ".ts",
}
TEXT_NAMES = {"package.json", "requirements.txt", "pyproject.toml"}


@dataclass(frozen=True)
class Artifact:
    path: str
    kind: str
    text: str
    diagnostics: tuple[str, ...] = ()


def kind_for(path: Path) -> str:
    suffix = path.suffix.lower()
    if path.name == "SKILL.md":
        return "skill"
    if path.name == "package.json":
        return "extension"
    if "mcp" in path.name.lower() and suffix == ".json":
        return "mcp"
    if suffix in {".py", ".js", ".ts", ".mjs", ".cjs", ".ps1", ".sh"}:
        return {".py": "python"}.get(suffix, "script")
    if path.name in TEXT_NAMES or suffix in {".json", ".toml", ".yaml", ".yml"}:
        return "manifest"
    return "text"


def is_dependency_dir(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered in {".git", "node_modules", "__pycache__", "site-packages", "dist-packages", ".mypy_cache", ".pytest_cache", ".ruff_cache", "bower_components"}
        or lowered.startswith((".venv", "venv", "env-"))
        or lowered.endswith(("-venv", "_venv"))
    )


def is_scannable(name: str) -> bool:
    return Path(name).suffix.lower() in TEXT_SUFFIXES or Path(name).name in TEXT_NAMES


def to_artifact(relative: str, raw: bytes) -> Artifact:
    path = Path(relative)
    if b"\0" in raw:
        return Artifact(relative, kind_for(path), "", ("Binary content skipped",))
    return Artifact(relative, kind_for(path), raw.decode("utf-8", errors="replace"))


def discover(target: str | Path) -> list[Artifact]:
    root = Path(target).resolve()
    if not root.exists():
        raise ValueError(f"Target does not exist: {root}")
    if root.suffix.lower() == ".vsix":
        return discover_vsix(root)
    if not root.is_dir():
        raise ValueError(f"Target is not a directory or .vsix archive: {root}")
    artifacts: list[Artifact] = []
    for current, dirs, files in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(d for d in dirs if not is_dependency_dir(d))
        for name in sorted(files):
            path = base / name
            if path.is_symlink() and root not in path.resolve().parents:
                continue
            if not is_scannable(name):
                continue
            relative = path.relative_to(root).as_posix()
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    artifacts.append(Artifact(relative, "skipped", "", ("File exceeds 1 MB limit",)))
                    continue
                raw = path.read_bytes()
            except OSError as error:
                artifacts.append(Artifact(relative, kind_for(path), "", (f"Read failed: {type(error).__name__}",)))
                continue
            artifacts.append(to_artifact(relative, raw))
    return artifacts


_TAMPER_DIAGNOSTIC = "Archive header mismatch (parser differential tampering)"


def _read_vsix_member(
    archive: zipfile.ZipFile,
    raw_fp: BinaryIO,
    info: zipfile.ZipInfo,
    total_bytes: int,
) -> tuple[bytes, int, int, bool]:
    raw_fp.seek(info.header_offset)
    lfh = raw_fp.read(30)
    if len(lfh) < 30 or lfh[:4] != b"PK\x03\x04":
        raise zipfile.BadZipFile("Invalid local file header")
    (
        _sig,
        _version,
        lfh_flags,
        lfh_method,
        _mtime,
        _mdate,
        lfh_crc,
        lfh_comp_size,
        lfh_uncomp_size,
        fname_len,
        extra_len,
    ) = struct.unpack("<4sHHHHHIIIHH", lfh)
    data_offset = info.header_offset + 30 + fname_len + extra_len
    header_tampered = lfh_method != info.compress_type or (
        (lfh_flags & 0x08) == 0
        and (
            lfh_crc != info.CRC
            or (
                lfh_comp_size != 0xFFFFFFFF
                and info.compress_size < 0xFFFFFFFF
                and lfh_comp_size != info.compress_size
            )
            or (
                lfh_uncomp_size != 0xFFFFFFFF
                and info.file_size < 0xFFFFFFFF
                and lfh_uncomp_size != info.file_size
            )
        )
    )

    chunks: list[bytes] = []
    member_bytes = 0
    if info.compress_type == zipfile.ZIP_DEFLATED and (lfh_flags & 0x01) == 0:
        decomp = zlib.decompressobj(-zlib.MAX_WBITS)
        raw_fp.seek(data_offset)
        comp_read = 0
        max_comp_bytes = (
            max(info.compress_size, lfh_comp_size if lfh_comp_size != 0xFFFFFFFF else 0)
            + MAX_FILE_BYTES
            + 1024
        )
        while (
            room := min(
                MAX_FILE_BYTES + 1 - member_bytes,
                MAX_TOTAL_ARCHIVE_BYTES + 1 - total_bytes,
            )
        ) > 0:
            if decomp.eof:
                break
            if decomp.unconsumed_tail:
                out = decomp.decompress(decomp.unconsumed_tail, min(_VSIX_CHUNK_BYTES, room))
            else:
                comp_chunk = raw_fp.read(min(_VSIX_CHUNK_BYTES, max(0, max_comp_bytes - comp_read)))
                if not comp_chunk:
                    out = decomp.flush(min(_VSIX_CHUNK_BYTES, room))
                    if out:
                        chunks.append(out)
                        member_bytes += len(out)
                        total_bytes += len(out)
                    break
                comp_read += len(comp_chunk)
                out = decomp.decompress(comp_chunk, min(_VSIX_CHUNK_BYTES, room))
            if out:
                chunks.append(out)
                member_bytes += len(out)
                total_bytes += len(out)
        if room > 0:
            if not decomp.eof:
                raise zipfile.BadZipFile("Truncated deflate stream")
            if info.file_size < 0xFFFFFFFF and member_bytes != info.file_size:
                header_tampered = True
    elif info.compress_type == zipfile.ZIP_STORED and (lfh_flags & 0x01) == 0:
        target_size = max(
            info.file_size,
            lfh_uncomp_size if (lfh_flags & 0x08) == 0 and lfh_uncomp_size != 0xFFFFFFFF else 0,
        )
        raw_fp.seek(data_offset)
        while member_bytes < target_size and (
            room := min(
                target_size - member_bytes,
                _VSIX_CHUNK_BYTES,
                MAX_FILE_BYTES + 1 - member_bytes,
                MAX_TOTAL_ARCHIVE_BYTES + 1 - total_bytes,
            )
        ) > 0:
            chunk = raw_fp.read(room)
            if not chunk:
                raise zipfile.BadZipFile("Truncated stored stream")
            chunks.append(chunk)
            member_bytes += len(chunk)
            total_bytes += len(chunk)
    else:
        with archive.open(info) as member_fp:
            while (
                to_read := min(
                    _VSIX_CHUNK_BYTES,
                    MAX_FILE_BYTES + 1 - member_bytes,
                    MAX_TOTAL_ARCHIVE_BYTES + 1 - total_bytes,
                )
            ) > 0:
                chunk = member_fp.read(to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                member_bytes += len(chunk)
                total_bytes += len(chunk)

    return b"".join(chunks), member_bytes, total_bytes, header_tampered


def discover_vsix(path: Path) -> list[Artifact]:
    artifacts: list[Artifact] = []
    try:
        with path.open("rb") as raw_fp, zipfile.ZipFile(raw_fp) as archive:
            members = sorted(
                (info for info in archive.infolist() if not info.is_dir()),
                key=lambda i: (posixpath.normpath(i.filename.replace("\\", "/")), i.filename),
            )
            if len(members) > MAX_ARCHIVE_MEMBERS:
                return [Artifact("", "skipped", "", (f"Archive exceeds {MAX_ARCHIVE_MEMBERS} members",))]
            total_bytes = 0
            for info in members:
                raw_name = info.filename.replace("\\", "/")
                if not raw_name or raw_name.startswith("/"):
                    continue
                if ".." in raw_name.split("/"):
                    continue
                relative = posixpath.normpath(raw_name)
                if relative == ".":
                    continue
                parts = relative.split("/")
                if ":" in parts[0]:
                    continue
                if any(is_dependency_dir(part) for part in parts[:-1]) or not is_scannable(relative):
                    continue
                raw, member_bytes, total_bytes, header_tampered = _read_vsix_member(
                    archive, raw_fp, info, total_bytes
                )
                extra_diags = (_TAMPER_DIAGNOSTIC,) if header_tampered else ()
                if total_bytes > MAX_TOTAL_ARCHIVE_BYTES:
                    artifacts.append(
                        Artifact(
                            relative,
                            "skipped",
                            "",
                            (f"Archive exceeds {MAX_TOTAL_ARCHIVE_BYTES // 1_000_000} MB total limit", *extra_diags),
                        )
                    )
                    break
                if member_bytes > MAX_FILE_BYTES:
                    artifacts.append(
                        Artifact(relative, "skipped", "", ("File exceeds 1 MB limit", *extra_diags))
                    )
                    continue
                artifact = to_artifact(relative, raw)
                if extra_diags:
                    artifact = Artifact(
                        artifact.path,
                        artifact.kind,
                        artifact.text,
                        (*artifact.diagnostics, *extra_diags),
                    )
                artifacts.append(artifact)
    except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error, struct.error) as error:
        raise ValueError(f"Target is not a readable archive: {path} ({type(error).__name__})") from error
    return artifacts
