from __future__ import annotations

import json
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


_MCP_CONFIG_NAMES = frozenset({
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "mcp.json",
    "mcp_config.json",
    "mcp_servers.json",
})
_NUL_DIAGNOSTIC = "Embedded NUL bytes stripped (obfuscation/smuggling)"
_ZIP_SLIP_PREFIX = "Archive path traversal entry rejected"


def kind_for(path: Path) -> str:
    lowered = path.name.lower()
    suffix = path.suffix.lower()
    if lowered == "skill.md":
        return "skill"
    if lowered == "package.json":
        return "extension"
    if suffix == ".json" and ("mcp" in lowered or lowered in _MCP_CONFIG_NAMES):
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


_MAX_JSON_DEPTH = 256


def _json_exceeds_depth(raw: str, max_depth: int = _MAX_JSON_DEPTH) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for ch in raw:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "}]" and depth > 0:
            depth -= 1
    return False


def _has_mcp_servers(text: str) -> bool:
    if '"mcpServers"' not in text:
        return False
    raw = text.lstrip("\ufeff")
    if _json_exceeds_depth(raw):
        return True
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, RecursionError):
        return False
    return isinstance(parsed, dict) and "mcpServers" in parsed


def to_artifact(relative: str, raw: bytes) -> Artifact:
    path = Path(relative)
    kind = kind_for(path)
    diagnostics: tuple[str, ...] = ()
    if b"\0" in raw:
        if not is_scannable(relative):
            return Artifact(relative, kind, "", ("Binary content skipped",))
        raw = raw.replace(b"\0", b"")
        diagnostics = (_NUL_DIAGNOSTIC,)
    text = raw.decode("utf-8-sig", errors="replace")
    if kind == "manifest" and path.suffix.lower() == ".json" and _has_mcp_servers(text):
        kind = "mcp"
    return Artifact(relative, kind, text, diagnostics)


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


def _is_zip_slip_path(raw_name: str) -> bool:
    if raw_name.startswith("/") or ".." in raw_name.split("/"):
        return True
    relative = posixpath.normpath(raw_name)
    if relative == ".":
        return False
    return ":" in relative.split("/")[0]


def _read_lfh_header(
    raw_fp: BinaryIO,
    info: zipfile.ZipInfo,
) -> tuple[int, int, int, int, int, str, int]:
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
    fname_bytes = raw_fp.read(fname_len)
    if len(fname_bytes) < fname_len:
        raise zipfile.BadZipFile("Truncated local file header filename")
    lfh_name = (
        fname_bytes.decode("utf-8", errors="replace")
        if (lfh_flags & 0x800)
        else fname_bytes.decode("cp437")
    )
    data_offset = info.header_offset + 30 + fname_len + extra_len
    return lfh_flags, lfh_method, lfh_crc, lfh_comp_size, lfh_uncomp_size, lfh_name, data_offset


def _read_vsix_member(
    archive: zipfile.ZipFile,
    raw_fp: BinaryIO,
    info: zipfile.ZipInfo,
    total_bytes: int,
) -> tuple[bytes, int, int, bool]:
    lfh_flags, lfh_method, lfh_crc, lfh_comp_size, lfh_uncomp_size, lfh_name, data_offset = (
        _read_lfh_header(raw_fp, info)
    )
    header_tampered = (
        lfh_name != info.filename
        or lfh_method != info.compress_type
        or (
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


_VSIX_ENTRY_EXTS = (".js", ".cjs", ".mjs", ".ts", ".json")


def _vsix_allowed_dep_targets(
    archive: zipfile.ZipFile,
    raw_fp: BinaryIO,
    members: list[zipfile.ZipInfo],
) -> tuple[set[str], set[str]]:
    allowed_files: set[str] = set()
    allowed_prefixes: set[str] = set()
    for info in members:
        raw_name = info.filename.replace("\\", "/")
        if not raw_name or _is_zip_slip_path(raw_name):
            continue
        relative = posixpath.normpath(raw_name)
        if relative == ".":
            continue
        parts = relative.split("/")
        if parts[-1].lower() != "package.json" or any(is_dependency_dir(part) for part in parts[:-1]):
            continue
        _, _, _, _, _, lfh_raw_name, _ = _read_lfh_header(raw_fp, info)
        if _is_zip_slip_path(lfh_raw_name.replace("\\", "/")):
            continue
        raw, member_bytes, _, _ = _read_vsix_member(archive, raw_fp, info, 0)
        if member_bytes > MAX_FILE_BYTES:
            continue
        text = raw.replace(b"\0", b"").decode("utf-8-sig", errors="replace").lstrip("\ufeff")
        if _json_exceeds_depth(text):
            continue
        try:
            manifest = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            continue
        if not isinstance(manifest, dict):
            continue
        entries: list[str] = []
        for field in ("main", "browser", "module", "bin"):
            val = manifest.get(field)
            if isinstance(val, str):
                entries.append(val)
            elif isinstance(val, dict):
                entries.extend(v for v in val.values() if isinstance(v, str))
        pkg_dir = "/".join(parts[:-1])
        for entry in entries:
            clean = entry.strip().replace("\\", "/")
            if not clean:
                continue
            joined = posixpath.normpath(f"{pkg_dir}/{clean}" if pkg_dir else clean)
            if joined in {"", ".", ".."} or joined.startswith(("../", "/")):
                continue
            segs = joined.split("/")
            dep_idx = next((idx for idx, seg in enumerate(segs) if is_dependency_dir(seg)), None)
            if dep_idx is None:
                continue
            allowed_files.add(joined)
            for ext in _VSIX_ENTRY_EXTS:
                allowed_files.add(f"{joined}{ext}")
            if len(segs) == dep_idx + 1:
                for ext in _VSIX_ENTRY_EXTS:
                    allowed_files.add(f"{joined}/index{ext}")
            elif segs[dep_idx + 1].startswith("@") and len(segs) >= dep_idx + 3:
                allowed_prefixes.add("/".join(segs[: dep_idx + 3]) + "/")
            else:
                allowed_prefixes.add("/".join(segs[: dep_idx + 2]) + "/")
    return allowed_files, allowed_prefixes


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
            allowed_dep_files, allowed_dep_prefixes = _vsix_allowed_dep_targets(
                archive, raw_fp, members
            )
            total_bytes = 0
            for info in members:
                raw_name = info.filename.replace("\\", "/")
                if not raw_name:
                    continue
                if _is_zip_slip_path(raw_name):
                    artifacts.append(
                        Artifact(raw_name, "skipped", "", (f"{_ZIP_SLIP_PREFIX}: {raw_name}",))
                    )
                    continue
                relative = posixpath.normpath(raw_name)
                if relative == ".":
                    continue
                _, _, _, _, _, lfh_raw_name, _ = _read_lfh_header(raw_fp, info)
                lfh_mismatch = lfh_raw_name != info.filename
                lfh_posix = lfh_raw_name.replace("\\", "/")
                if _is_zip_slip_path(lfh_posix):
                    artifacts.append(
                        Artifact(
                            relative,
                            "skipped",
                            "",
                            (_TAMPER_DIAGNOSTIC, f"{_ZIP_SLIP_PREFIX}: {lfh_posix}"),
                        )
                    )
                    continue
                parts = relative.split("/")
                scan_path = relative
                in_dep_dir = any(is_dependency_dir(part) for part in parts[:-1])
                dep_allowed = in_dep_dir and (
                    relative in allowed_dep_files
                    or any(relative.startswith(prefix) for prefix in allowed_dep_prefixes)
                )
                if (in_dep_dir and not dep_allowed) or not is_scannable(relative):
                    if not lfh_mismatch:
                        continue
                    lfh_rel = posixpath.normpath(lfh_posix)
                    if lfh_rel == "." or not is_scannable(lfh_rel):
                        artifacts.append(Artifact(relative, "skipped", "", (_TAMPER_DIAGNOSTIC,)))
                        continue
                    scan_path = lfh_rel
                raw, member_bytes, total_bytes, header_tampered = _read_vsix_member(
                    archive, raw_fp, info, total_bytes
                )
                extra_diags = (_TAMPER_DIAGNOSTIC,) if header_tampered else ()
                if total_bytes > MAX_TOTAL_ARCHIVE_BYTES:
                    artifacts.append(
                        Artifact(
                            scan_path,
                            "skipped",
                            "",
                            (f"Archive exceeds {MAX_TOTAL_ARCHIVE_BYTES // 1_000_000} MB total limit", *extra_diags),
                        )
                    )
                    break
                if member_bytes > MAX_FILE_BYTES:
                    artifacts.append(
                        Artifact(scan_path, "skipped", "", ("File exceeds 1 MB limit", *extra_diags))
                    )
                    continue
                artifact = to_artifact(scan_path, raw)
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
