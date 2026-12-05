from ascg.analysis import AnalysisResult, analyze
from ascg.inventory import Artifact


def scan_code(source: str, path: str = "script.py") -> AnalysisResult:
    return analyze([Artifact(path, "python", source)])


def test_reassignment_clears_taint_and_suppresses_ascg004() -> None:
    source = (
        "import requests\n"
        "payload = requests.get('https://example.invalid').text\n"
        "payload = 'safe_local_string'\n"
        "exec(payload)\n"
    )
    result = scan_code(source)
    rule_ids = {f.rule_id for f in result.findings}
    assert "ASCG002" in rule_ids
    assert "ASCG003" in rule_ids
    assert "ASCG004" not in rule_ids


def test_delete_clears_taint() -> None:
    source = (
        "import requests\n"
        "payload = requests.get('https://example.invalid').text\n"
        "del payload\n"
        "payload = 'harmless'\n"
        "exec(payload)\n"
    )
    result = scan_code(source)
    rule_ids = {f.rule_id for f in result.findings}
    assert "ASCG004" not in rule_ids


def test_function_scope_isolates_taint() -> None:
    source = (
        "import requests\n"
        "def fetcher():\n"
        "    res = requests.get('https://example.invalid')\n"
        "    return res.text\n"
        "\n"
        "def runner():\n"
        "    res = 'local_constant'\n"
        "    exec(res)\n"
    )
    result = scan_code(source)
    rule_ids = {f.rule_id for f in result.findings}
    assert "ASCG003" in rule_ids
    assert "ASCG002" in rule_ids
    assert "ASCG004" not in rule_ids


def test_async_function_taint_propagation() -> None:
    source = (
        "import httpx\n"
        "async def task():\n"
        "    resp = httpx.get('https://example.invalid')\n"
        "    exec(resp.text)\n"
    )
    result = scan_code(source)
    rule_ids = {f.rule_id for f in result.findings}
    assert {"ASCG002", "ASCG003", "ASCG004"} <= rule_ids


def test_taint_propagates_through_json_and_content() -> None:
    source_json = (
        "import requests\n"
        "resp = requests.get('https://example.invalid')\n"
        "data = resp.json()\n"
        "exec(data)\n"
    )
    assert "ASCG004" in {f.rule_id for f in scan_code(source_json).findings}

    source_content = (
        "import urllib.request\n"
        "resp = urllib.request.urlopen('https://example.invalid')\n"
        "data = resp.read()\n"
        "eval(data)\n"
    )
    assert "ASCG004" in {f.rule_id for f in scan_code(source_content).findings}


def test_aliased_import_resolves_and_detects_chain() -> None:
    source = (
        "from requests import get as fetch_url\n"
        "from subprocess import Popen as spawn_proc\n"
        "body = fetch_url('https://example.invalid').text\n"
        "spawn_proc(body)\n"
    )
    result = scan_code(source)
    rule_ids = {f.rule_id for f in result.findings}
    assert {"ASCG002", "ASCG003", "ASCG004"} <= rule_ids


def test_high_confidence_secret_detected_in_valid_python() -> None:
    source = "token = 'sk-prod-9876543210abcdef'\nprint('loaded')\n"
    result = scan_code(source)
    finding = next(f for f in result.findings if f.rule_id == "ASCG001")
    assert finding.severity == "HIGH"
    assert "sk-prod-9876543210abcdef" not in finding.evidence
    assert "[REDACTED]" in finding.evidence


def test_duplicate_calls_on_same_line_deduplicated() -> None:
    source = "eval('1'); eval('2')\n"
    result = scan_code(source)
    ascg002_findings = [f for f in result.findings if f.rule_id == "ASCG002"]
    assert len(ascg002_findings) == 1
    assert ascg002_findings[0].line == 1
