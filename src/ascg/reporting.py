from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from html import escape
from urllib.parse import quote

from ascg.analysis import AnalysisResult, Finding

SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SARIF_SECURITY_SEVERITY = {
    "CRITICAL": "9.0",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "2.5",
    "INFO": "1.0",
}


def _sanitize_uri(raw: str) -> str:
    posix = raw.strip().replace("\\", "/")
    if not posix:
        return "unknown"
    is_abs = (
        bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", posix))
        or bool(re.match(r"^[A-Za-z]:", posix))
        or posix.startswith("/")
    )
    stack: list[str] = []
    escaped_root = False
    for part in posix.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if stack:
                stack.pop()
            else:
                escaped_root = True
            continue
        stack.append(part)

    if is_abs or escaped_root:
        leaf = next((seg for seg in reversed(stack) if ":" not in seg), None)
        kept = [leaf] if leaf else ["unknown"]
    else:
        kept = stack if stack else ["unknown"]

    return "/".join(quote(seg, safe="") for seg in kept)


def _fingerprint(uri: str, finding: Finding) -> str:
    payload = f"{uri}|{finding.rule_id}|{finding.line}|{finding.evidence}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def render_sarif(result: AnalysisResult) -> str:
    rules_by_id: dict[str, Finding] = {}
    for finding in result.findings:
        rules_by_id.setdefault(finding.rule_id, finding)

    rules = [
        {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": sample.title},
            "help": {"text": sample.recommendation},
            "defaultConfiguration": {"level": SARIF_LEVELS.get(sample.severity, "warning")},
            "properties": {
                "security-severity": SARIF_SECURITY_SEVERITY.get(sample.severity, "5.0"),
                "capabilities": list(sample.capabilities),
                "tags": ["security", "supply-chain", *sample.capabilities],
            },
        }
        for rule_id, sample in sorted(rules_by_id.items())
    ]

    results = []
    for finding in result.findings:
        uri = _sanitize_uri(finding.path)
        line = max(1, finding.line)
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVELS.get(finding.severity, "warning"),
                "message": {"text": f"{finding.title}. {finding.recommendation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": line,
                                "snippet": {"text": finding.evidence},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(uri, finding),
                },
                "properties": {
                    "severity": finding.severity,
                    "capabilities": list(finding.capabilities),
                },
            }
        )

    notifications = [
        {"level": "warning", "message": {"text": diag}}
        for diag in result.diagnostics
    ]

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-supply-chain-guard",
                        "version": "0.1.0",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": notifications,
                        "properties": {
                            "scannedFiles": result.scanned_files,
                            "findingsCount": len(result.findings),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2) + "\n"


def render(result: AnalysisResult, format: str = "terminal") -> str:
    if format == "json":
        return json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n"
    if format == "html":
        return render_html(result)
    if format == "sarif":
        return render_sarif(result)
    if format != "terminal":
        raise ValueError(f"Unknown format: {format}")
    counts = Counter(f.severity for f in result.findings)
    lines = [f"Scanned {result.scanned_files} files; {len(result.findings)} findings."]
    lines.extend(f"{severity}: {counts[severity]}" for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if counts[severity])
    lines.extend(f"{f.severity} {f.rule_id} {f.path}:{f.line} {f.title}" for f in result.findings)
    lines.extend(f"WARNING {d}" for d in result.diagnostics)
    return "\n".join(lines) + "\n"


def render_html(result: AnalysisResult) -> str:
    rows = "".join(
        f"<tr data-severity='{escape(f.severity, quote=True)}'>"
        f"<td><span class='badge {escape(f.severity, quote=True)}'>{escape(f.severity)}</span></td>"
        f"<td><code>{escape(f.rule_id)}</code></td><td>{escape(f.title)}<small>{escape(f.path)}:{f.line}</small></td>"
        f"<td><code>{escape(f.evidence)}</code><p>{escape(f.recommendation)}</p></td></tr>"
        for f in result.findings
    )
    return f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>ASCG 扫描报告</title>
<style>body{{font:15px system-ui;max-width:1200px;margin:40px auto;padding:0 20px;background:#f6f7f9;color:#18212f}}h1{{font-size:28px}}table{{border-collapse:collapse;width:100%;background:white}}td{{padding:14px;border-bottom:1px solid #ddd;vertical-align:top}}small{{display:block;color:#667085;margin-top:6px}}code{{overflow-wrap:anywhere}}.badge{{font-weight:700}}.CRITICAL,.HIGH{{color:#b42318}}.MEDIUM{{color:#b54708}}select{{padding:8px;margin:10px 0}}p{{margin-bottom:0}}</style>
<h1>Agent Supply Chain Guard</h1><p>扫描 {result.scanned_files} 个文件，发现 {len(result.findings)} 项静态证据。命中不等于恶意，请结合上下文复核。</p>
<label>严重级别 <select id='filter' onchange="document.querySelectorAll('tbody tr').forEach(r=>r.hidden=this.value!=='ALL'&&r.dataset.severity!==this.value)"><option>ALL</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select></label>
<table><thead><tr><th>级别</th><th>规则</th><th>位置</th><th>证据与建议</th></tr></thead><tbody>{rows}</tbody></table></html>"""
