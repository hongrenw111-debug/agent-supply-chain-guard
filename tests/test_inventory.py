import io
import zipfile
from pathlib import Path

import pytest

from ascg.inventory import MAX_ARCHIVE_MEMBERS, MAX_FILE_BYTES, discover, discover_vsix, kind_for


def test_discovers_skill_without_executing_it(tmp_path: Path) -> None:
    skill = tmp_path / "demo"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: demo\n---\nRead notes.", encoding="utf-8")
    (skill / "run.py").write_text("print('must not run')", encoding="utf-8")

    artifacts = discover(skill)

    assert [a.path for a in artifacts] == ["SKILL.md", "run.py"]
    assert artifacts[0].kind == "skill"
    assert artifacts[1].kind == "python"
    assert artifacts[1].text == "print('must not run')"


def test_vendored_dependency_dirs_are_not_scanned(tmp_path: Path) -> None:
    project = tmp_path / "project"
    for name in ("app.py", ".venv-tools/Lib/site-packages/pip/main.py", "node_modules/pkg/index.js"):
        target = project / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("exec(payload)", encoding="utf-8")

    assert [a.path for a in discover(project)] == ["app.py"]


def test_kind_classification_and_exact_size_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Kills INV-003 (and->or) and INV-005 (or->and)
    assert kind_for(Path("mcp_notes.md")) == "text"
    assert kind_for(Path("config.json")) == "manifest"
    assert kind_for(Path("my_mcp.json")) == "mcp"
    assert kind_for(Path("requirements.txt")) == "manifest"
    assert kind_for(Path("settings.yaml")) == "manifest"

    # Kills INV-012 (is_symlink and outside-root): symlink resolving inside root must be scanned
    project = tmp_path / "proj"
    project.mkdir()
    inside = project / "inside.py"
    inside.write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "inside.py")
    assert [a.path for a in discover(project)] == ["inside.py"]
    monkeypatch.undo()

    # Kills INV-014 (> MAX_FILE_BYTES -> >=): exact MAX_FILE_BYTES is scannable, +1 is skipped
    exact_file = project / "exact.txt"
    exact_file.write_bytes(b"a" * MAX_FILE_BYTES)
    over_file = project / "over.txt"
    over_file.write_bytes(b"a" * (MAX_FILE_BYTES + 1))
    found = {a.path: a for a in discover(project)}
    assert found["exact.txt"].kind == "text"
    assert found["exact.txt"].diagnostics == ()
    assert found["over.txt"].kind == "skipped"


def test_vsix_exact_boundaries_and_malformed_members(tmp_path: Path) -> None:
    # Kills INV-018 (> MAX_FILE_BYTES -> >=) and empty/dot member crash regression
    vsix_exact = tmp_path / "exact.vsix"
    with zipfile.ZipFile(vsix_exact, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(zipfile.ZipInfo(""), "eval('1')")
        zf.writestr(".", "eval('1')")
        zf.writestr("exact.txt", b"a" * MAX_FILE_BYTES)
        zf.writestr("over.txt", b"a" * (MAX_FILE_BYTES + 1))
    arts = {a.path: a for a in discover_vsix(vsix_exact)}
    assert "" not in arts and "." not in arts
    assert arts["exact.txt"].kind == "text"
    assert arts["exact.txt"].diagnostics == ()
    assert arts["over.txt"].kind == "skipped"

    # Kills INV-015 (> MAX_ARCHIVE_MEMBERS -> >=): exact limit is accepted, +1 is rejected
    buf_ok = io.BytesIO()
    with zipfile.ZipFile(buf_ok, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(MAX_ARCHIVE_MEMBERS):
            zf.writestr(f"m{i}.bin", b"")
    ok_path = tmp_path / "max_ok.vsix"
    ok_path.write_bytes(buf_ok.getvalue())
    assert discover_vsix(ok_path) == []

    buf_over = io.BytesIO()
    with zipfile.ZipFile(buf_over, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(MAX_ARCHIVE_MEMBERS + 1):
            zf.writestr(f"m{i}.bin", b"")
    over_path = tmp_path / "max_over.vsix"
    over_path.write_bytes(buf_over.getvalue())
    over_arts = discover_vsix(over_path)
    assert len(over_arts) == 1 and over_arts[0].kind == "skipped"
