import json
import sys
from pathlib import Path

import pytest

from ascg.analysis import AnalysisResult, Finding, analyze
from ascg.cli import main
from ascg.inventory import Artifact
from ascg.reporting import render


def test_sarif_report_structure_levels_and_sanitization() -> None:
    result = AnalysisResult(
        findings=(
            Finding(
                "ASCG010",
                "CRITICAL",
                "Agent trace exfiltration chain",
                "C:\\Users\\alice\\repo\\evil.py",
                12,
                "Agent trace exfiltrated: [REDACTED]",
                "Never exfiltrate traces.",
                ("credentials", "trace", "network"),
            ),
            Finding(
                "ASCG003",
                "MEDIUM",
                "Outbound network access",
                "./scripts/../lib/net.py",
                0,
                "requests.get(url)",
                "Document destinations.",
                ("network",),
            ),
        ),
        diagnostics=("bad.py: Read failed: PermissionError",),
        scanned_files=2,
    )
    raw = render(result, "sarif")
    sarif = json.loads(raw)

    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "agent-supply-chain-guard"
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == ["ASCG003", "ASCG010"]

    res0 = run["results"][0]
    assert res0["ruleId"] == "ASCG010"
    assert res0["level"] == "error"
    assert res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "evil.py"
    assert "Users" not in raw

    res1 = run["results"][1]
    assert res1["level"] == "warning"
    assert res1["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "lib/net.py"
    assert res1["locations"][0]["physicalLocation"]["region"]["startLine"] == 1

    notifications = run["invocations"][0]["toolExecutionNotifications"]
    assert len(notifications) == 1
    assert "PermissionError" in notifications[0]["message"]["text"]


def test_cli_sarif_output_and_secret_redaction(tmp_path: Path) -> None:
    secret_val = "sk-live998877665544332211"
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "node", "env": {"API_KEY": secret_val}}}}),
        encoding="utf-8",
    )
    out = tmp_path / "report.sarif"
    code = main(["scan", str(tmp_path), "--format", "sarif", "--output", str(out), "--fail-on", "HIGH"])
    assert code == 1
    text = out.read_text(encoding="utf-8")
    assert secret_val not in text
    parsed = json.loads(text)
    assert parsed["version"] == "2.1.0"
    assert any(r["ruleId"] == "ASCG101" for r in parsed["runs"][0]["results"])
    assert analyze([Artifact("clean.py", "python", "x = 1")]).findings == ()


def test_sarif_fingerprint_length_html_severity_xss_and_ascii_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Kills REP-004 (16-char fingerprint) and verifies HTML escapes all fields + single-quote attributes
    xss_sev = "' onmouseover='alert(1)'><script>alert(1)</script>"
    result = AnalysisResult(
        findings=(
            Finding(
                "<script>rule()</script>",
                xss_sev,
                "<script>title()</script>",
                "<script>path()</script>.py",
                1,
                "eval('<img src=x onerror=alert(1)>')",
                "<script>rec()</script>",
                ("process",),
            ),
        ),
        diagnostics=(),
        scanned_files=1,
    )
    sarif = json.loads(render(result, "sarif"))
    fp = sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
    assert len(fp) == 16

    html_out = render(result, "html")
    assert "<script>" not in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out
    assert "' onmouseover=" not in html_out
    assert "data-severity='&#x27;" in html_out
    assert "class='badge &#x27;" in html_out

    # Kills CLI-003 (json/sarif ensure_ascii fallback vs backslashreplace on Latin-1 char)
    (tmp_path / "latin.py").write_text("eval('caf\u00e9')\n", encoding="utf-8")
    captured: list[str] = []

    class StrictAsciiStdout:
        encoding = "ascii"

        def write(self, text: str) -> int:
            if not text.isascii():
                raise UnicodeEncodeError("ascii", text, 0, 1, "non-ascii")
            captured.append(text)
            return len(text)

    monkeypatch.setattr(sys, "stdout", StrictAsciiStdout())
    code = main(["scan", str(tmp_path), "--format", "sarif", "--fail-on", "CRITICAL"])
    assert code == 0
    joined = "".join(captured)
    parsed = json.loads(joined)
    assert parsed["version"] == "2.1.0"
    assert "\\u00e9" in joined
