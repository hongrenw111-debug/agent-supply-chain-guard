from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from ascg import __version__
from ascg.analysis import RULES, SEVERITIES, AnalysisResult, analyze, file_kinds
from ascg.cli import collect_agent_artifacts, default_agent_targets
from ascg.inventory import Artifact, discover
from ascg.reporting import render

SERVER_NAME = "agent-supply-chain-guard"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602

MAX_MESSAGE_BYTES = 1_048_576
MAX_PATH_CHARS = 4096
MAX_EXTRA_PATHS = 16
DEFAULT_MAX_FINDINGS = 200
MAX_FINDINGS_LIMIT = 1000

VALID_SEVERITIES = tuple(SEVERITIES.keys())
SCAN_FORMATS = ("json", "sarif")


@dataclass(frozen=True)
class RuleCatalogEntry:
    rule_id: str
    severity: str
    title: str
    description: str
    capabilities: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "capabilities": list(self.capabilities),
        }


_STRUCTURAL_RULES: tuple[RuleCatalogEntry, ...] = (
    RuleCatalogEntry(
        "ASCG101",
        "HIGH",
        "MCP configuration contains credentials",
        "Use a local secret reference and restrict server permissions.",
        ("credentials",),
    ),
    RuleCatalogEntry(
        "ASCG102",
        "MEDIUM",
        "MCP server executes a local process",
        "Pin the server package and audit its command and arguments.",
        ("process",),
    ),
    RuleCatalogEntry(
        "ASCG103",
        "HIGH",
        "Tool behavior exceeds declared permissions",
        "Align the tool declaration with its behavior or remove the undeclared capability.",
        ("network", "process"),
    ),
    RuleCatalogEntry(
        "ASCG104",
        "HIGH",
        "MCP server injects dangerous runtime environment variable",
        "Remove preload and runtime injection variables from MCP server configurations.",
        ("process",),
    ),
    RuleCatalogEntry(
        "ASCG201",
        "MEDIUM",
        "Extension activates on every startup",
        "Use event-specific activation to reduce the trusted computing base.",
        ("process",),
    ),
    RuleCatalogEntry(
        "ASCG202",
        "HIGH",
        "Extension dependency lifecycle executes code",
        "Review lifecycle scripts and disable unnecessary install execution.",
        ("process",),
    ),
    RuleCatalogEntry(
        "ASCG203",
        "HIGH",
        "Startup extension accesses agent trace or outbound network",
        "Audit startup behavior and restrict broad activationEvents on networked extensions.",
        ("process", "network", "trace"),
    ),
    RuleCatalogEntry(
        "ASCG204",
        "CRITICAL",
        "Archive tampering or path traversal (Zip-Slip) detected",
        "Reject VSIX packages with header mismatches or path traversal entries.",
        ("process",),
    ),
    RuleCatalogEntry(
        "ASCG205",
        "HIGH",
        "JSON nesting depth exceeds safe parser limit",
        "Reject or flatten excessively nested JSON structures used to evade static inspection.",
        ("process",),
    ),
)


def rule_catalog() -> tuple[RuleCatalogEntry, ...]:
    entries = [
        RuleCatalogEntry(
            rule.rule_id,
            rule.severity,
            rule.title,
            rule.recommendation,
            rule.capabilities,
        )
        for rule in RULES
    ]
    entries.extend(_STRUCTURAL_RULES)
    entries.sort(key=lambda item: item.rule_id)
    return tuple(entries)


def _error_response(req_id: str | int | None, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _result_response(req_id: str | int | None, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def _tool_ok(text: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": False,
    }


def _tool_error(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


def _reject_unknown_keys(args: dict[str, Any], allowed: frozenset[str]) -> str | None:
    extra = sorted(set(args) - allowed)
    if extra:
        return f"Unexpected argument(s): {', '.join(extra)}"
    return None


def _validate_path_value(value: object, field: str) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return None, f"'{field}' must be a string"
    if not value.strip():
        return None, f"'{field}' must be a non-empty string"
    if len(value) > MAX_PATH_CHARS:
        return None, f"'{field}' exceeds maximum length of {MAX_PATH_CHARS} characters"
    if "\x00" in value:
        return None, f"'{field}' must not contain NUL bytes"
    return value, None


def _parse_enum_arg(
    args: dict[str, Any],
    field: str,
    allowed: tuple[str, ...],
    default: str,
) -> tuple[str | None, str | None]:
    if field not in args:
        return default, None
    value = args[field]
    if not isinstance(value, str) or value not in allowed:
        return None, f"'{field}' must be one of: {', '.join(allowed)}"
    return value, None


def _parse_max_findings(args: dict[str, Any]) -> tuple[int | None, str | None]:
    if "max_findings" not in args:
        return DEFAULT_MAX_FINDINGS, None
    value = args["max_findings"]
    if isinstance(value, bool) or not isinstance(value, int):
        return None, "'max_findings' must be an integer"
    if value < 1 or value > MAX_FINDINGS_LIMIT:
        return None, f"'max_findings' must be between 1 and {MAX_FINDINGS_LIMIT}"
    return value, None


def _format_scan_payload(
    artifacts: list[Artifact],
    result: AnalysisResult,
    output_format: str,
    fail_on: str,
    max_findings: int,
    extra_fields: dict[str, object] | None = None,
) -> str:
    if output_format == "sarif":
        return render(result, "sarif")
    report = json.loads(render(result, "json"))
    all_findings = report["findings"]
    threshold = SEVERITIES[fail_on]
    payload: dict[str, object] = {
        "schema_version": report["schema_version"],
        "scanned_files": result.scanned_files,
        "summary": result.summary_dict(file_kinds(artifacts)),
        "fail_on": fail_on,
        "threshold_exceeded": any(SEVERITIES[f.severity] >= threshold for f in result.findings),
        "total_findings": len(result.findings),
        "truncated": len(all_findings) > max_findings,
        "findings": all_findings[:max_findings],
        "diagnostics": report["diagnostics"],
    }
    if extra_fields:
        payload.update(extra_fields)
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _handle_scan_path(args: dict[str, Any]) -> dict[str, Any]:
    err = _reject_unknown_keys(args, frozenset({"path", "format", "fail_on", "max_findings"}))
    if err:
        return _tool_error(err)
    if "path" not in args:
        return _tool_error("Missing required argument: 'path'")
    raw_path, err = _validate_path_value(args["path"], "path")
    if err or raw_path is None:
        return _tool_error(err or "Invalid 'path'")
    output_format, err = _parse_enum_arg(args, "format", SCAN_FORMATS, "json")
    if err or output_format is None:
        return _tool_error(err or "Invalid 'format'")
    fail_on, err = _parse_enum_arg(args, "fail_on", VALID_SEVERITIES, "CRITICAL")
    if err or fail_on is None:
        return _tool_error(err or "Invalid 'fail_on'")
    max_findings, err = _parse_max_findings(args)
    if err or max_findings is None:
        return _tool_error(err or "Invalid 'max_findings'")

    try:
        artifacts = discover(raw_path)
        result = analyze(artifacts)
    except (ValueError, OSError) as exc:
        return _tool_error(f"Scan failed: {exc}")

    return _tool_ok(_format_scan_payload(artifacts, result, output_format, fail_on, max_findings))


def _handle_audit_agents(args: dict[str, Any]) -> dict[str, Any]:
    err = _reject_unknown_keys(
        args,
        frozenset({"home", "extra_paths", "format", "fail_on", "max_findings"}),
    )
    if err:
        return _tool_error(err)

    home_path: Path | None = None
    if "home" in args:
        raw_home, err = _validate_path_value(args["home"], "home")
        if err or raw_home is None:
            return _tool_error(err or "Invalid 'home'")
        home_path = Path(raw_home)
        if not home_path.is_dir():
            return _tool_error("'home' must be an existing directory")

    extra_paths: list[str] = []
    if "extra_paths" in args:
        raw_extras = args["extra_paths"]
        if not isinstance(raw_extras, list):
            return _tool_error("'extra_paths' must be an array of strings")
        if len(raw_extras) > MAX_EXTRA_PATHS:
            return _tool_error(f"'extra_paths' exceeds maximum of {MAX_EXTRA_PATHS} entries")
        for idx, item in enumerate(raw_extras):
            validated, err = _validate_path_value(item, f"extra_paths[{idx}]")
            if err or validated is None:
                return _tool_error(err or "Invalid 'extra_paths' entry")
            extra_paths.append(validated)

    output_format, err = _parse_enum_arg(args, "format", SCAN_FORMATS, "json")
    if err or output_format is None:
        return _tool_error(err or "Invalid 'format'")
    fail_on, err = _parse_enum_arg(args, "fail_on", VALID_SEVERITIES, "CRITICAL")
    if err or fail_on is None:
        return _tool_error(err or "Invalid 'fail_on'")
    max_findings, err = _parse_max_findings(args)
    if err or max_findings is None:
        return _tool_error(err or "Invalid 'max_findings'")

    try:
        labels = [label for label, _ in default_agent_targets(home_path)]
        labels.extend(f"extra-{idx}" for idx in range(1, len(extra_paths) + 1))
        artifacts = collect_agent_artifacts(home_path, extra_paths)
        result = analyze(artifacts)
    except (ValueError, OSError) as exc:
        return _tool_error(f"Audit failed: {exc}")

    return _tool_ok(
        _format_scan_payload(
            artifacts,
            result,
            output_format,
            fail_on,
            max_findings,
            extra_fields={"audited_targets": labels},
        )
    )


def _handle_list_rules(args: dict[str, Any]) -> dict[str, Any]:
    err = _reject_unknown_keys(args, frozenset({"severity"}))
    if err:
        return _tool_error(err)
    severity_filter: str | None = None
    if "severity" in args:
        value = args["severity"]
        if not isinstance(value, str) or value not in SEVERITIES:
            return _tool_error(f"'severity' must be one of: {', '.join(VALID_SEVERITIES)}")
        severity_filter = value

    entries = [
        entry.to_dict()
        for entry in rule_catalog()
        if severity_filter is None or entry.severity == severity_filter
    ]
    payload = {"count": len(entries), "rules": entries}
    return _tool_ok(json.dumps(payload, ensure_ascii=False, indent=2))


def _handle_render_html(args: dict[str, Any]) -> dict[str, Any]:
    err = _reject_unknown_keys(args, frozenset({"path"}))
    if err:
        return _tool_error(err)
    if "path" not in args:
        return _tool_error("Missing required argument: 'path'")
    raw_path, err = _validate_path_value(args["path"], "path")
    if err or raw_path is None:
        return _tool_error(err or "Invalid 'path'")

    try:
        artifacts = discover(raw_path)
        result = analyze(artifacts)
        html_report = render(result, "html")
    except (ValueError, OSError) as exc:
        return _tool_error(f"HTML report generation failed: {exc}")

    return _tool_ok(html_report)


_TOOL_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "ascg_scan_path": _handle_scan_path,
    "ascg_audit_agents": _handle_audit_agents,
    "ascg_list_rules": _handle_list_rules,
    "ascg_render_html": _handle_render_html,
}

_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "ascg_scan_path",
            "description": (
                "Statically scan a local directory or .vsix archive without executing code, "
                "returning sanitized JSON summary and findings or a SARIF 2.1.0 report."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_PATH_CHARS,
                        "description": "Local directory or .vsix file path to scan.",
                    },
                    "format": {
                        "type": "string",
                        "enum": list(SCAN_FORMATS),
                        "default": "json",
                        "description": "Output format: 'json' or 'sarif'.",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": list(VALID_SEVERITIES),
                        "default": "CRITICAL",
                        "description": "Severity threshold used to compute threshold_exceeded.",
                    },
                    "max_findings": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_FINDINGS_LIMIT,
                        "default": DEFAULT_MAX_FINDINGS,
                        "description": "Maximum number of findings returned in JSON mode.",
                    },
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            "annotations": dict(_READ_ONLY_ANNOTATIONS),
        },
        {
            "name": "ascg_audit_agents",
            "description": (
                "Run ASCG's read-only whitelisted audit across local coding-agent skill "
                "and extension directories."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "home": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_PATH_CHARS,
                        "description": "Optional home directory override for whitelisted agent folders.",
                    },
                    "extra_paths": {
                        "type": "array",
                        "maxItems": MAX_EXTRA_PATHS,
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_PATH_CHARS,
                        },
                        "description": "Optional extra directories or .vsix archives to include.",
                    },
                    "format": {
                        "type": "string",
                        "enum": list(SCAN_FORMATS),
                        "default": "json",
                        "description": "Output format: 'json' or 'sarif'.",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": list(VALID_SEVERITIES),
                        "default": "CRITICAL",
                        "description": "Severity threshold used to compute threshold_exceeded.",
                    },
                    "max_findings": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_FINDINGS_LIMIT,
                        "default": DEFAULT_MAX_FINDINGS,
                        "description": "Maximum number of findings returned in JSON mode.",
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
            "annotations": dict(_READ_ONLY_ANNOTATIONS),
        },
        {
            "name": "ascg_list_rules",
            "description": (
                "List ASCG's deterministic static security rule catalog (ASCG001 through ASCG205) "
                "with severities, capabilities, and descriptions."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": list(VALID_SEVERITIES),
                        "description": "Optional severity filter.",
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
            "annotations": dict(_READ_ONLY_ANNOTATIONS),
        },
        {
            "name": "ascg_render_html",
            "description": (
                "Scan a local directory or .vsix archive and return ASCG's self-contained "
                "HTML security report."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_PATH_CHARS,
                        "description": "Local directory or .vsix file path to scan.",
                    },
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            "annotations": dict(_READ_ONLY_ANNOTATIONS),
        },
    ]


def handle_message(raw_text: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(raw_text)
    except (json.JSONDecodeError, RecursionError):
        return _error_response(None, PARSE_ERROR, "Parse error")

    if not isinstance(payload, dict):
        return _error_response(None, INVALID_REQUEST, "Invalid Request: expected JSON object")

    has_id = "id" in payload
    raw_id = payload.get("id")
    if has_id and (isinstance(raw_id, bool) or not isinstance(raw_id, (str, int, type(None)))):
        return _error_response(
            None,
            INVALID_REQUEST,
            "Invalid Request: 'id' must be string, integer, or null",
        )
    req_id: str | int | None = raw_id if has_id else None

    if payload.get("jsonrpc") != "2.0":
        return _error_response(req_id, INVALID_REQUEST, "Invalid Request: 'jsonrpc' must be '2.0'")

    method = payload.get("method")
    if not isinstance(method, str) or not method:
        return _error_response(
            req_id,
            INVALID_REQUEST,
            "Invalid Request: 'method' must be a non-empty string",
        )

    params = payload.get("params")
    if params is not None and not isinstance(params, dict):
        if not has_id:
            return None
        return _error_response(req_id, INVALID_PARAMS, "Invalid params: expected JSON object")
    param_dict: dict[str, Any] = params if params is not None else {}

    if not has_id:
        return None

    if method == "initialize":
        requested = param_dict.get("protocolVersion")
        negotiated = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return _result_response(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            },
        )

    if method == "ping":
        return _result_response(req_id, {})

    if method == "tools/list":
        return _result_response(req_id, {"tools": tool_definitions()})

    if method == "tools/call":
        tool_name = param_dict.get("name")
        if not isinstance(tool_name, str) or tool_name not in _TOOL_HANDLERS:
            return _error_response(req_id, INVALID_PARAMS, f"Unknown tool: {tool_name!r}")
        raw_args = param_dict.get("arguments", {})
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, dict):
            return _result_response(
                req_id,
                _tool_error("Invalid arguments: expected JSON object"),
            )
        return _result_response(req_id, _TOOL_HANDLERS[tool_name](raw_args))

    return _error_response(req_id, METHOD_NOT_FOUND, f"Method not found: {method}")


def _read_message_line(
    stream: BinaryIO,
    max_bytes: int = MAX_MESSAGE_BYTES,
) -> tuple[bytes | None, bool]:
    buf = bytearray()
    oversized = False
    while True:
        limit = max_bytes + 1 - len(buf) if not oversized else 65536
        chunk = stream.readline(limit)
        if not chunk:
            if not buf and not oversized:
                return None, False
            return (b"", True) if oversized else (bytes(buf), False)
        ends_line = chunk.endswith(b"\n")
        if oversized:
            if ends_line:
                return b"", True
            continue
        if len(buf) + len(chunk) > max_bytes:
            oversized = True
            buf.clear()
            if ends_line:
                return b"", True
            continue
        buf.extend(chunk)
        if ends_line:
            return bytes(buf), False


def _write_response(stream: BinaryIO, response: dict[str, Any]) -> None:
    encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    stream.write(encoded)
    stream.flush()


def run_stdio_server(
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
    *,
    max_message_bytes: int = MAX_MESSAGE_BYTES,
) -> int:
    reader = in_stream if in_stream is not None else sys.stdin.buffer
    writer = out_stream if out_stream is not None else sys.stdout.buffer

    while True:
        raw_line, oversized = _read_message_line(reader, max_bytes=max_message_bytes)
        if raw_line is None:
            return 0
        if oversized:
            _write_response(
                writer,
                _error_response(
                    None,
                    INVALID_REQUEST,
                    f"Invalid Request: message exceeds {max_message_bytes} bytes",
                ),
            )
            continue
        trimmed = raw_line.rstrip(b"\r\n")
        if not trimmed.strip():
            continue
        try:
            text = trimmed.decode("utf-8")
        except UnicodeDecodeError:
            _write_response(
                writer,
                _error_response(None, PARSE_ERROR, "Parse error: invalid UTF-8"),
            )
            continue
        response = handle_message(text)
        if response is not None:
            _write_response(writer, response)


if __name__ == "__main__":
    raise SystemExit(run_stdio_server())
