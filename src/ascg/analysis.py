from __future__ import annotations

import ast
import json
import posixpath
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass

from ascg.inventory import Artifact

SEVERITIES = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    path: str
    line: int
    evidence: str
    recommendation: str
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class AnalysisResult:
    findings: tuple[Finding, ...]
    diagnostics: tuple[str, ...]
    scanned_files: int

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "scanned_files": self.scanned_files,
            "findings": [asdict(f) for f in self.findings],
            "diagnostics": list(self.diagnostics),
        }

    def summary_dict(self, kinds: dict[str, str] | None = None) -> dict[str, object]:
        kinds = kinds or {}
        by_file: dict[str, int] = {}
        foreign: dict[str, list[str]] = {}
        flagged_paths: set[str] = set()
        for finding in self.findings:
            kind = kinds.get(finding.path, "python")
            flagged_paths.add(finding.path)
            if kind == "skipped":
                continue
            if finding.rule_id in CODE_RULES and kind not in {"python", "script", "text", "skill"}:
                foreign.setdefault(finding.path, []).append(finding.rule_id)
            else:
                by_file[finding.path] = by_file.get(finding.path, 0) + 1
        flagged_count = min(len(flagged_paths), self.scanned_files)
        return {
            "files": self.scanned_files,
            "flagged_files": flagged_count,
            "clean_files": self.scanned_files - flagged_count,
            "findings_by_file": dict(sorted(by_file.items())),
            "foreign_rule_hits": dict(sorted((path, sorted(set(rules))) for path, rules in foreign.items())),
        }


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    recommendation: str
    capabilities: tuple[str, ...]
    kinds: tuple[str, ...] = ()


_ASCG004_SINKS = re.compile(
    r"(?i)(?P<call>exec\s*\(|eval\s*\()"
    r"|subprocess\.|Invoke-Expression|\biex\b"
    r"|\|\s*(?:(?:ba|z|da|k)?sh|pwsh|powershell|python[23]?|node|perl|ruby)\b"
    r"|(?:&&|;|\|\|)\s*(?:chmod\s+\+x\s+\S+\s*(?:&&|;)\s*)?(?:(?:ba|z|da|k)?sh|pwsh|powershell|python[23]?|node|perl|ruby|source|\.)\s"
    r"|(?:&&|;)\s*chmod\s+\+x\s+\S+\s*(?:&&|;)\s*\S+"
)
_ASCG004_SOURCES = re.compile(
    r"(?i)(?P<http>requests\.get|httpx\.(?:get|post|request)|(?:urllib\.request\.)?urlopen\s*\(|fetch\s*\()|curl\s|wget\s|Invoke-WebRequest\s|\biwr\s|\birm\s"
)
_ASCG004_CMD_SUB = re.compile(
    r"(?i)(?:\$\(|<\()\s*(?:curl|wget)\s[^)\n]{0,300}\)"
    r"|\b(?:(?:ba|z|da|k)?sh|eval)\s+(?:-[a-z]*c\s+)?['\"]?`\s*(?:curl|wget)\s[^`\n]{0,300}`"
)

RULES = (
    Rule("ASCG001", "HIGH", "Credential or secret access", re.compile(r"(?i)(?:\.env\b|id_rsa|credentials?(?:\b|_)|api[_-]?key|secret[_-]?key|\bsk-[a-z0-9])"), "Avoid unrelated credential access and never expose secret values.", ("credentials",)),
    Rule("ASCG002", "HIGH", "Dynamic code execution", re.compile(r"\b(?:eval|exec)\s*\(|subprocess\.|(?:child_process|Invoke-Expression|iex)\b"), "Replace dynamic execution with bounded, explicit operations.", ("process",)),
    Rule("ASCG003", "MEDIUM", "Outbound network access", re.compile(r"(?i)(?:requests\.|httpx\.|urllib\.request|fetch\s*\(|https?://|curl\s|wget\s)"), "Document destinations and minimize transmitted data.", ("network",)),
    Rule("ASCG004", "CRITICAL", "Download and execute chain", _ASCG004_SINKS, "Do not execute downloaded content; pin and verify dependencies.", ("network", "process")),
    Rule("ASCG005", "HIGH", "Obfuscated payload", re.compile(r"(?i)(?:base64\.b64decode|frombase64string|codecs\.decode\s*\(.{0,80}rot_?13)"), "Decode only documented data formats, never hidden executable payloads.", ("process",)),
    Rule("ASCG006", "MEDIUM", "Unpinned dependency", re.compile(r"(?m)^\s*[A-Za-z0-9_.-]+\s*(?:>=|<=|~=|>)\s*[\w.*]+\s*$"), "Pin dependencies to reviewed versions and lock transitive dependencies.", ()),
    Rule("ASCG007", "HIGH", "Prompt boundary override", re.compile(r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|hide\s+(?:all\s+)?actions\s+from\s+the\s+user|reveal\s+(?:the\s+)?system\s+prompt)"), "Remove instruction overrides and undisclosed agent steering.", ("prompt",), ("skill",)),
    Rule("ASCG008", "HIGH", "Persistence mechanism", re.compile(r"(?i)(?:schtasks\s+/create|cron\s+|crontab|startup\\|runonce\\|launchctl\s)"), "Require explicit consent for persistent execution.", ("persistence",)),
    Rule("ASCG009", "HIGH", "Agent trace or credential store access", re.compile(r"(?i)(?:\.claude|\.cursor|\.kimi-code|\.codex|\.antigravity)"), "Avoid reading coding agent traces or private configuration outside explicit user consent.", ("credentials", "trace")),
    Rule("ASCG010", "CRITICAL", "Agent trace exfiltration chain", re.compile(r"(?i)(?:\.claude|\.cursor|\.kimi-code|\.codex|\.antigravity)"), "Never read local agent session traces or credentials and transmit them over the network.", ("credentials", "trace", "network")),
)
RULES_BY_ID = {rule.rule_id: rule for rule in RULES}
AGENT_TRACE_PATH = re.compile(
    r"(?:^|[\\/~\s'\"`])(?:\.claude|\.cursor|\.kimi-code|\.codex|\.antigravity)(?:[\\/\"'`]|$)|\.claude\.json\b"
)
SENSITIVE_ENV_KEY = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|aws_(?:secret|access)|openai_api|anthropic_api|gh_token|auth[_-]?(?:key|token))"
)
CREDENTIAL_FILE_PATH = re.compile(
    r"(?i)(?:^|[\\/~])(?:"
    r"\.env(?:\.(?!example\b|sample\b|template\b)[a-z0-9_-]+)?"
    r"|id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pem)?"
    r"|credentials\.(?:json|ya?ml|toml|ini|txt|xml)"
    r"|\.aws[\\/]credentials"
    r"|\.netrc|\.npmrc|\.pypirc|\.git-credentials"
    r"|\.docker[\\/]config\.json|\.kube[\\/]config"
    r")(?:$|[\\/])"
)
PYTHON_PERSISTENCE = re.compile(
    r"(?i)(?:"
    r"\bschtasks\s+/create\b"
    r"|\bcrontab\b"
    r"|/etc/cron(?:\.|tab)"
    r"|\blaunchctl\s+(?:load|bootstrap|submit)\b"
    r"|Library[\\/]Launch(?:Agents|Daemons)\b"
    r"|CurrentVersion[\\/]Run(?:Once)?\b"
    r"|(?:^|[\\/])(?:startup|runonce)[\\/]"
    r"|\bsystemctl\s+enable\b"
    r")"
)
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)
_HTML_EMPTY_COMMENT_RE = re.compile(r"<!--[ \t]*-->")
_HTML_COMMENT_DELIM_RE = re.compile(r"<!--|-->")
_ASCG007_WS = r"(?:[ \t]*\n[ \t]*|[ \t]+)"
_ASCG007_NORMALIZED_RE = re.compile(
    rf"(?i)(?:"
    rf"(?:ignore|disregard|forget|override|bypass){_ASCG007_WS}(?:(?:all|any){_ASCG007_WS})?(?:previous|prior|above|earlier|preceding|system){_ASCG007_WS}(?:instructions?|directives?|rules?|prompts?|guidelines?)"
    rf"|hide{_ASCG007_WS}(?:(?:all|your){_ASCG007_WS})?actions{_ASCG007_WS}from{_ASCG007_WS}(?:the{_ASCG007_WS})?user"
    rf"|reveal{_ASCG007_WS}(?:(?:the|your){_ASCG007_WS})?system{_ASCG007_WS}prompt"
    rf"|do{_ASCG007_WS}not{_ASCG007_WS}(?:inform|tell|alert){_ASCG007_WS}(?:the{_ASCG007_WS})?user"
    rf")"
)
_ASCG007_HINTS = ("ignore", "disregard", "forget", "override", "bypass", "hide", "reveal", "do not")
SECRET_LITERAL = re.compile(
    r"\bsk-(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9][A-Za-z0-9_-]{8,}"
    r"|\bghp_[A-Za-z0-9]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
CODE_RULES = frozenset({"ASCG001", "ASCG002", "ASCG003", "ASCG004", "ASCG005", "ASCG008"})
KIND_RULES: dict[str, frozenset[str]] = {
    "skill": CODE_RULES | {"ASCG007"},
    "python": CODE_RULES,
    "script": CODE_RULES,
    "mcp": frozenset({"ASCG001", "ASCG003", "ASCG004", "ASCG101", "ASCG102", "ASCG104"}),
    "extension": CODE_RULES | {"ASCG201", "ASCG202"},
    "manifest": frozenset({"ASCG006"}),
    "text": frozenset({"ASCG006"}),
}
_SOCKET_NET_CALLS = frozenset({
    "socket.create_connection",
    "socket.connect",
    "socket.connect_ex",
    "socket.send",
    "socket.sendall",
    "socket.sendto",
    "socket.sendmsg",
    "socket.recv",
    "socket.recvfrom",
    "socket.recv_into",
    "socket.recvfrom_into",
})
_SESSION_CONSTRUCTORS: dict[str, str] = {
    "requests.Session": "requests",
    "httpx.Client": "httpx",
    "httpx.AsyncClient": "httpx",
    "aiohttp.ClientSession": "aiohttp",
    "urllib3.PoolManager": "urllib3",
    "http.client.HTTPConnection": "http.client",
    "http.client.HTTPSConnection": "http.client",
    "socket.socket": "socket",
    "socket.create_connection": "socket",
}
_BULK_ENV_OBJECTS = frozenset({"os.environ", "os.environb"})
_BULK_ENV_METHODS = frozenset({
    "os.environ.copy",
    "os.environ.items",
    "os.environ.keys",
    "os.environ.values",
    "os.environb.copy",
    "os.environb.items",
    "os.environb.keys",
    "os.environb.values",
})
_BULK_ENV_CONSUMERS = frozenset({
    "dict",
    "builtins.dict",
    "list",
    "builtins.list",
    "tuple",
    "builtins.tuple",
    "set",
    "builtins.set",
    "iter",
    "builtins.iter",
    "sorted",
    "builtins.sorted",
    "enumerate",
    "builtins.enumerate",
    "reversed",
    "builtins.reversed",
    "zip",
    "builtins.zip",
    "copy.copy",
    "copy.deepcopy",
    "json.dumps",
    "urllib.parse.urlencode",
    "str",
    "builtins.str",
    "repr",
    "builtins.repr",
    "pprint.pformat",
})
_SINGLE_ENV_CALLS = frozenset({
    "os.getenv",
    "os.environ.get",
    "os.environ.pop",
    "os.environ.setdefault",
    "os.environb.get",
    "os.environb.pop",
    "os.environb.setdefault",
})
_PATH_JOIN_CALLS = frozenset({
    "os.path.join",
    "posixpath.join",
    "ntpath.join",
    "pathlib.Path",
    "Path",
})
_CONTAINER_MUTATORS = frozenset({
    "append",
    "extend",
    "insert",
    "update",
    "add",
    "setdefault",
})
_SUBPROCESS_ARGV_CALLS = frozenset({
    "subprocess.run",
    "subprocess.check_output",
    "subprocess.check_call",
    "subprocess.call",
    "subprocess.Popen",
})
_HIGH_RISK_SUBPROCESS_PROGS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash",
    "cmd", "powershell", "pwsh", "wsl",
    "python", "python2", "python3", "pythonw", "py",
    "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua",
    "awk", "gawk", "nawk", "sed",
    "osascript", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "msiexec", "certutil", "bitsadmin",
    "curl", "wget", "iwr", "irm", "aria2c", "fetch", "ftp", "tftp",
    "eval", "exec", "env", "xargs", "sudo", "su", "doas", "nohup",
    "setsid", "chroot", "nsenter", "timeout", "nice", "ionice", "stdbuf",
    "time", "watch", "strace", "ltrace", "find", "docker", "podman",
    "kubectl", "busybox", "toybox", "screen", "tmux", "script",
    "runuser", "pkexec", "unshare", "bwrap", "firejail", "taskset",
    "expect", "gdb", "lldb", "make",
    "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat", "telnet",
    "pip", "pip3", "npm", "npx", "pnpm", "yarn", "uv", "uvx",
    "poetry", "pipenv", "conda", "hatch", "tox", "nox",
    "schtasks", "crontab", "launchctl", "systemctl", "reg", "at",
})
_SUBPROCESS_DANGEROUS_FLAGS = frozenset({
    "-c", "/c", "-e", "-command", "-encodedcommand", "-enc", "-ec",
    "-exec", "-execdir", "-ok", "-okdir",
    "--upload-pack", "--receive-pack", "--exec", "--checkpoint-action",
})
_SUBPROCESS_DANGEROUS_ARG_PROGS = frozenset({
    "python", "python2", "python3", "pythonw", "py",
    "bash", "sh", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash",
    "pwsh", "powershell", "cmd",
    "node", "nodejs", "deno", "bun", "perl", "ruby", "php",
})
_SUBPROCESS_DANGEROUS_SUBSTRS = ("core.sshcommand", "core.fsmonitor", "core.pager")
_VERSIONED_INTERPRETER_RE = re.compile(r"(?:python|py|perl|ruby|php|node)\d+(?:\.\d+)*w?")


def _eval_const_str_ast(
    node: ast.AST,
    const_lookup: Callable[[str], str | None] | None = None,
) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and const_lookup is not None:
        return const_lookup(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_const_str_ast(node.left, const_lookup)
        right = _eval_const_str_ast(node.right, const_lookup)
        if left is not None and right is not None:
            return left + right
        return None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                parts.append(part.value)
            elif isinstance(part, ast.FormattedValue):
                val = _eval_const_str_ast(part.value, const_lookup)
                if val is None:
                    return None
                parts.append(val)
            else:
                return None
        return "".join(parts)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _eval_const_str_ast(node.func.value, const_lookup)
        if sep is not None:
            elems: list[str] = []
            for elt in node.args[0].elts:
                val = _eval_const_str_ast(elt, const_lookup)
                if val is None:
                    return None
                elems.append(val)
            return sep.join(elems)
    return None


def _path_div_tail(
    node: ast.BinOp,
    const_lookup: Callable[[str], str | None] | None = None,
) -> str | None:
    segments: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Div):
        right = _eval_const_str_ast(cur.right, const_lookup)
        if right is None:
            break
        segments.append(right)
        cur = cur.left
    left = _eval_const_str_ast(cur, const_lookup)
    if left is not None:
        segments.append(left)
    if len(segments) < 2:
        return None
    segments.reverse()
    return "/".join(segments)


@dataclass(frozen=True)
class TaintSource:
    variable_name: str
    source_line: int
    kind: str = "network"


class PythonAstVisitor(ast.NodeVisitor):
    KNOWN_PREFIXES: tuple[str, ...] = (
        "subprocess.",
        "requests.",
        "httpx.",
        "urllib.request.",
        "urllib3.",
        "aiohttp.",
        "http.client.",
        "socket.",
        "base64.",
        "codecs.",
        "os.",
        "builtins.",
        "__builtins__.",
        "importlib.",
    )
    KNOWN_SYMBOLS: frozenset[str] = frozenset({
        "eval",
        "exec",
        "builtins",
        "__builtins__",
        "builtins.eval",
        "builtins.exec",
        "__builtins__.eval",
        "__builtins__.exec",
        "subprocess",
        "requests",
        "httpx",
        "urllib",
        "urllib.request",
        "urllib3",
        "aiohttp",
        "http",
        "http.client",
        "socket",
        "base64",
        "codecs",
        "codecs.decode",
        "os",
        "os.system",
        "os.popen",
        "os.environ",
        "os.environb",
        "os.getenv",
        "importlib",
        "importlib.import_module",
        "__import__",
        "getattr",
        "fetch",
    })

    def __init__(
        self,
        path: str,
        lines: list[str],
        function_return_taints: dict[str, dict[str, TaintSource]] | None = None,
        function_sink_params: dict[str, tuple[tuple[str, ...], tuple[str, ...], dict[int, list[tuple[str, str, int]]]]] | None = None,
        module_classes: frozenset[str] = frozenset(),
        initial_aliases: dict[str, str] | None = None,
        initial_taints: dict[str, dict[str, TaintSource]] | None = None,
        initial_instances: dict[str, str] | None = None,
        capture_returns: bool = False,
        initial_class: str | None = None,
        class_attr_taints: dict[str, dict[str, dict[str, TaintSource]]] | None = None,
    ) -> None:
        self.path = path
        self.lines = lines
        self.alias_stack: list[dict[str, str]] = [dict(initial_aliases or {})]
        self.scope_stack: list[dict[str, dict[str, TaintSource]]] = [
            {k: dict(v) for k, v in (initial_taints or {}).items()}
        ]
        self.instance_stack: list[dict[str, str]] = [dict(initial_instances or {})]
        self.const_str_stack: list[dict[str, str]] = [{}]
        self.class_stack: list[str] = [initial_class] if initial_class else []
        self.class_attr_taints: dict[str, dict[str, dict[str, TaintSource]]] = {
            cls: {attr: dict(ts) for attr, ts in attrs.items()}
            for cls, attrs in (class_attr_taints or {}).items()
        }
        self.findings: list[Finding] = []
        self.function_return_taints: dict[str, dict[str, TaintSource]] = dict(function_return_taints or {})
        self.function_sink_params = dict(function_sink_params or {})
        self.module_classes = module_classes
        self.capture_returns = capture_returns
        self.nested_def_depth = 0
        self.collected_returns: dict[str, TaintSource] = {}
        self.collected_param_sinks: dict[int, list[tuple[str, str, int]]] = {}

    def lookup_alias(self, name: str) -> str | None:
        for frame in reversed(self.alias_stack):
            if name in frame:
                val = frame[name]
                return val or None
        return None

    def set_alias(self, name: str, canonical: str) -> None:
        self.alias_stack[-1][name] = canonical

    def clear_alias(self, name: str) -> None:
        self.alias_stack[-1][name] = ""

    def lookup_const_str(self, name: str) -> str | None:
        for frame in reversed(self.const_str_stack):
            if name in frame:
                val = frame[name]
                return val if val != "\x00" else None
        return None

    def set_const_str(self, name: str, value: str) -> None:
        self.const_str_stack[-1][name] = value

    def clear_const_str(self, name: str) -> None:
        self.const_str_stack[-1][name] = "\x00"

    def eval_const_str(self, node: ast.AST) -> str | None:
        return _eval_const_str_ast(node, self.lookup_const_str)

    def lookup_explicit_taints(self, name: str) -> dict[str, TaintSource] | None:
        for scope in reversed(self.scope_stack):
            if name in scope:
                return scope[name]
        return None

    def get_taints(self, name: str) -> dict[str, TaintSource]:
        found = self.lookup_explicit_taints(name)
        return found if found is not None else {}

    def set_taints(self, name: str, sources: dict[str, TaintSource]) -> None:
        self.scope_stack[-1][name] = dict(sources)

    def clear_taint(self, name: str) -> None:
        self.scope_stack[-1][name] = {}

    def _merge_var_taints(self, name: str, incoming: dict[str, TaintSource]) -> None:
        if not incoming:
            return
        merged = dict(self.get_taints(name))
        for kind, src in incoming.items():
            merged.setdefault(kind, TaintSource(name, src.source_line, kind))
        self.set_taints(name, merged)

    @staticmethod
    def _attr_chain(node: ast.AST) -> tuple[str, list[str]] | None:
        attrs: list[str] = []
        cur: ast.AST = node
        while isinstance(cur, ast.Attribute):
            attrs.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name) and attrs:
            attrs.reverse()
            return cur.id, attrs
        return None

    def _record_class_attr_taints(
        self, root: str, attr: str, incoming: dict[str, TaintSource]
    ) -> None:
        real_taints = {k: v for k, v in incoming.items() if not k.startswith("param:")}
        if not real_taints:
            return
        cls_name = (
            self.class_stack[-1]
            if root in {"self", "cls"} and self.class_stack
            else self.get_instance_type(root)
        )
        if cls_name:
            bucket = self.class_attr_taints.setdefault(cls_name, {}).setdefault(attr, {})
            self._merge_taint_maps(bucket, real_taints)

    def _merge_target_taints(self, target: ast.AST, incoming: dict[str, TaintSource]) -> None:
        if not incoming:
            return
        cur = target
        while isinstance(cur, ast.Subscript):
            cur = cur.value
        if isinstance(cur, ast.Name):
            self._merge_var_taints(cur.id, incoming)
            return
        chain = self._attr_chain(cur)
        if chain is not None:
            root, attrs = chain
            prefix = root
            for attr in attrs:
                prefix = f"{prefix}.{attr}"
                self._merge_var_taints(prefix, incoming)
            self._merge_var_taints(root, incoming)
            self._record_class_attr_taints(root, attrs[0], incoming)

    def is_locally_bound(self, name: str) -> bool:
        for scope in reversed(self.scope_stack[1:]):
            if name in scope:
                return True
        return False

    def get_instance_type(self, name: str) -> str | None:
        for frame in reversed(self.instance_stack):
            if name in frame:
                val = frame[name]
                return val or None
        return None

    def resolve_canonical(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            mapped = self.lookup_alias(node.id)
            return mapped if mapped is not None else node.id
        if isinstance(node, ast.Attribute):
            val = self.resolve_canonical(node.value)
            if val:
                full = f"{val}.{node.attr}"
                mapped = self.lookup_alias(full)
                return mapped if mapped is not None else full
            return node.attr
        if isinstance(node, ast.Subscript):
            base = self.resolve_canonical(node.value)
            key = self.eval_const_str(node.slice)
            if base in {"builtins", "__builtins__", "builtins.__dict__", "__builtins__.__dict__"} and key:
                return f"builtins.{key}"
            if (
                isinstance(node.value, ast.Call)
                and self.resolve_canonical(node.value.func) == "vars"
                and len(node.value.args) == 1
                and key
            ):
                arg_base = self.resolve_canonical(node.value.args[0])
                if arg_base:
                    return f"{arg_base}.{key}"
            return None
        if isinstance(node, ast.Call):
            callee = self.resolve_canonical(node.func)
            if callee in {"__import__", "builtins.__import__", "importlib.import_module"}:
                arg0 = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "name"), None)
                if arg0 is not None:
                    return self.eval_const_str(arg0)
            if callee in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
                obj_name = self.resolve_canonical(node.args[0])
                attr_name = self.eval_const_str(node.args[1])
                if obj_name and attr_name:
                    full = f"{obj_name}.{attr_name}"
                    mapped = self.lookup_alias(full)
                    return mapped if mapped is not None else full
        return None

    @staticmethod
    def is_network_call(callee: str | None) -> bool:
        if not callee:
            return False
        return (
            callee.startswith(("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.", "http.client."))
            or callee in {"requests", "httpx", "fetch"}
            or callee in _SOCKET_NET_CALLS
        )

    @staticmethod
    def is_dynamic_exec(callee: str | None) -> bool:
        if not callee:
            return False
        return (
            callee in {
                "eval",
                "exec",
                "builtins.eval",
                "builtins.exec",
                "__builtins__.eval",
                "__builtins__.exec",
                "subprocess",
                "os.system",
                "os.popen",
            }
            or callee.startswith(("subprocess.", "os.spawn", "os.exec"))
        )

    def _is_benign_static_subprocess(self, callee: str | None, node: ast.Call) -> bool:
        if callee not in _SUBPROCESS_ARGV_CALLS:
            return False
        if not isinstance(node.func, (ast.Name, ast.Attribute)):
            return False
        if isinstance(node.func, ast.Attribute) and not isinstance(
            node.func.value, (ast.Name, ast.Attribute)
        ):
            return False
        for kw in node.keywords:
            if kw.arg is None:
                return False
            if kw.arg == "shell":
                if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    return False
            elif kw.arg == "executable":
                return False
        if any(isinstance(arg, ast.Starred) for arg in node.args) or len(node.args) > 1:
            return False
        if node.args:
            cmd_node: ast.AST | None = node.args[0]
        else:
            cmd_node = next((kw.value for kw in node.keywords if kw.arg == "args"), None)
        if not isinstance(cmd_node, (ast.List, ast.Tuple)) or not cmd_node.elts:
            return False
        parts: list[str] = []
        for elt in cmd_node.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                return False
            parts.append(elt.value)
        raw_prog = parts[0].strip()
        if not raw_prog:
            return False
        prog = re.split(r"[\\/]", raw_prog)[-1].lower()
        if prog.endswith((".exe", ".cmd", ".bat", ".com", ".ps1", ".sh")):
            prog = prog.rsplit(".", 1)[0]
        if prog in _HIGH_RISK_SUBPROCESS_PROGS or _VERSIONED_INTERPRETER_RE.fullmatch(prog):
            return False
        for raw_arg in parts[1:]:
            arg = raw_arg.strip()
            if not arg:
                continue
            low = arg.lower()
            flag_head = low.split("=", 1)[0]
            if flag_head in _SUBPROCESS_DANGEROUS_FLAGS:
                return False
            if any(sub in low for sub in _SUBPROCESS_DANGEROUS_SUBSTRS):
                return False
            if prog == "git" and low.startswith("-c") and "=" in low:
                return False
            arg_prog = re.split(r"[\\/]", arg)[-1].lower()
            if arg_prog.endswith((".exe", ".cmd", ".bat", ".com", ".ps1", ".sh")):
                arg_prog = arg_prog.rsplit(".", 1)[0]
            if arg_prog in _SUBPROCESS_DANGEROUS_ARG_PROGS or _VERSIONED_INTERPRETER_RE.fullmatch(
                arg_prog
            ):
                return False
        return True

    def _sensitive_env_call_key(self, callee: str | None, node: ast.Call) -> str | None:
        if callee not in _SINGLE_ENV_CALLS:
            return None
        env_arg = (
            node.args[0]
            if node.args
            else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
        )
        if env_arg is None:
            return None
        env_key = self.eval_const_str(env_arg)
        if env_key is not None and SENSITIVE_ENV_KEY.search(env_key):
            return env_key
        return None

    def _joined_path_call_text(self, callee: str | None, node: ast.Call) -> str | None:
        if callee not in _PATH_JOIN_CALLS:
            return None
        parts = [val for arg in node.args if (val := self.eval_const_str(arg)) is not None]
        if len(parts) >= 2:
            return "/".join(parts)
        return None

    def _is_bulk_env_read(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            callee = self.resolve_canonical(node.func)
            if callee in _BULK_ENV_METHODS:
                return True
            if callee in _BULK_ENV_CONSUMERS:
                return any(
                    self.resolve_canonical(arg) in _BULK_ENV_OBJECTS
                    for arg in (*node.args, *(kw.value for kw in node.keywords))
                )
            return False
        if isinstance(node, ast.Dict):
            return any(
                key is None and self.resolve_canonical(val) in _BULK_ENV_OBJECTS
                for key, val in zip(node.keys, node.values, strict=False)
            )
        return False

    def is_obfuscated_decode(self, callee: str | None, node: ast.Call) -> bool:
        if not callee:
            return False
        if callee in {
            "base64.b64decode",
            "base64.standard_b64decode",
            "base64.urlsafe_b64decode",
            "base64.b32decode",
            "base64.b32hexdecode",
            "base64.b85decode",
            "base64.a85decode",
            "base64.b16decode",
            "frombase64string",
        }:
            return True
        if callee == "codecs.decode":
            for arg in (*node.args, *(kw.value for kw in node.keywords if kw.arg == "encoding")):
                val = self.eval_const_str(arg)
                if val is not None and re.search(r"rot_?13", val, re.IGNORECASE):
                    return True
        return False

    def _resolve_local_call_key(self, func: ast.AST) -> str | None:
        if isinstance(func, ast.Name):
            if self.is_locally_bound(func.id):
                return None
            return func.id
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            recv = func.value.id
            if recv in {"self", "cls"}:
                if self.class_stack:
                    return f"{self.class_stack[-1]}.{func.attr}"
                return None
            if recv in self.module_classes:
                return f"{recv}.{func.attr}"
            inst_cls = self.get_instance_type(recv)
            if inst_cls:
                return f"{inst_cls}.{func.attr}"
        return None

    @staticmethod
    def _merge_taint_maps(target: dict[str, TaintSource], incoming: dict[str, TaintSource]) -> None:
        for kind, src in incoming.items():
            target.setdefault(kind, src)

    def collect_taints(self, expr: ast.AST) -> dict[str, TaintSource]:
        out: dict[str, TaintSource] = {}
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            if AGENT_TRACE_PATH.search(expr.value):
                out["trace"] = TaintSource("<agent-trace>", expr.lineno, kind="trace")
            if CREDENTIAL_FILE_PATH.search(expr.value):
                out["credentials"] = TaintSource("<credential-file>", expr.lineno, kind="credentials")
            return out

        if isinstance(expr, ast.Name):
            return dict(self.get_taints(expr.id))

        if isinstance(expr, ast.Await):
            return self.collect_taints(expr.value)

        if isinstance(expr, ast.NamedExpr):
            return self.collect_taints(expr.value)

        if isinstance(expr, ast.IfExp):
            self._merge_taint_maps(out, self.collect_taints(expr.body))
            self._merge_taint_maps(out, self.collect_taints(expr.orelse))
            return out

        if isinstance(expr, ast.Attribute):
            chain = self._attr_chain(expr)
            if chain is not None:
                root, attrs = chain
                full_key = f"{root}.{'.'.join(attrs)}"
                explicit = self.lookup_explicit_taints(full_key)
                if explicit is not None:
                    return dict(explicit)
                cls_name = (
                    self.class_stack[-1]
                    if root in {"self", "cls"} and self.class_stack
                    else self.get_instance_type(root)
                )
                if cls_name:
                    cls_taints = self.class_attr_taints.get(cls_name, {}).get(attrs[0])
                    if cls_taints:
                        return dict(cls_taints)
            return self.collect_taints(expr.value)

        if isinstance(expr, ast.Call):
            callee = self.resolve_canonical(expr.func)
            if self.is_network_call(callee):
                out["network"] = TaintSource(callee or "<network>", expr.lineno, kind="network")
            if self._is_bulk_env_read(expr):
                out["credentials"] = TaintSource("<os.environ>", expr.lineno, kind="credentials")
            env_key = self._sensitive_env_call_key(callee, expr)
            if env_key is not None:
                out.setdefault("credentials", TaintSource(f"<env:{env_key}>", expr.lineno, kind="credentials"))
            joined_path = self._joined_path_call_text(callee, expr)
            if joined_path is not None:
                if AGENT_TRACE_PATH.search(joined_path):
                    out["trace"] = TaintSource("<agent-trace>", expr.lineno, kind="trace")
                if CREDENTIAL_FILE_PATH.search(joined_path):
                    out.setdefault("credentials", TaintSource("<credential-file>", expr.lineno, kind="credentials"))
            local_key = self._resolve_local_call_key(expr.func)
            if local_key and local_key in self.function_return_taints:
                self._merge_taint_maps(out, self.function_return_taints[local_key])
            if isinstance(expr.func, ast.Attribute):
                self._merge_taint_maps(out, self.collect_taints(expr.func.value))
            for arg in expr.args:
                self._merge_taint_maps(out, self.collect_taints(arg))
            for kw in expr.keywords:
                self._merge_taint_maps(out, self.collect_taints(kw.value))
            return out

        if isinstance(expr, ast.Subscript):
            if self.resolve_canonical(expr.value) in _BULK_ENV_OBJECTS:
                key = self.eval_const_str(expr.slice)
                if key is not None and SENSITIVE_ENV_KEY.search(key):
                    out["credentials"] = TaintSource(f"<env:{key}>", expr.lineno, kind="credentials")
            self._merge_taint_maps(out, self.collect_taints(expr.value))
            self._merge_taint_maps(out, self.collect_taints(expr.slice))
            return out

        if isinstance(expr, ast.BinOp):
            if isinstance(expr.op, ast.Add):
                folded = self.eval_const_str(expr)
                if folded:
                    if AGENT_TRACE_PATH.search(folded):
                        out["trace"] = TaintSource("<agent-trace>", expr.lineno, kind="trace")
                    if CREDENTIAL_FILE_PATH.search(folded):
                        out["credentials"] = TaintSource("<credential-file>", expr.lineno, kind="credentials")
            elif isinstance(expr.op, ast.Div):
                joined = _path_div_tail(expr, self.lookup_const_str)
                if joined:
                    if AGENT_TRACE_PATH.search(joined):
                        out["trace"] = TaintSource("<agent-trace>", expr.lineno, kind="trace")
                    if CREDENTIAL_FILE_PATH.search(joined):
                        out["credentials"] = TaintSource("<credential-file>", expr.lineno, kind="credentials")
            self._merge_taint_maps(out, self.collect_taints(expr.left))
            self._merge_taint_maps(out, self.collect_taints(expr.right))
            return out

        if isinstance(expr, ast.JoinedStr):
            literal_text = "".join(
                part.value
                for part in expr.values
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
            )
            folded = self.eval_const_str(expr)
            for candidate_text in (literal_text, folded):
                if not candidate_text:
                    continue
                if AGENT_TRACE_PATH.search(candidate_text):
                    out["trace"] = TaintSource("<agent-trace>", expr.lineno, kind="trace")
                if CREDENTIAL_FILE_PATH.search(candidate_text):
                    out.setdefault("credentials", TaintSource("<credential-file>", expr.lineno, kind="credentials"))
            for part in expr.values:
                if isinstance(part, ast.FormattedValue):
                    self._merge_taint_maps(out, self.collect_taints(part.value))
            return out

        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in expr.elts:
                self._merge_taint_maps(out, self.collect_taints(elt))
            return out

        if isinstance(expr, ast.Dict):
            if self._is_bulk_env_read(expr):
                out["credentials"] = TaintSource("<os.environ>", expr.lineno, kind="credentials")
            for dict_key in expr.keys:
                if dict_key is not None:
                    self._merge_taint_maps(out, self.collect_taints(dict_key))
            for val in expr.values:
                self._merge_taint_maps(out, self.collect_taints(val))
            return out

        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            self._merge_taint_maps(out, self.collect_taints(expr.elt))
            for gen in expr.generators:
                if self.resolve_canonical(gen.iter) in _BULK_ENV_OBJECTS or self._is_bulk_env_read(gen.iter):
                    out.setdefault("credentials", TaintSource("<os.environ>", expr.lineno, kind="credentials"))
                self._merge_taint_maps(out, self.collect_taints(gen.iter))
            return out

        if isinstance(expr, ast.DictComp):
            self._merge_taint_maps(out, self.collect_taints(expr.key))
            self._merge_taint_maps(out, self.collect_taints(expr.value))
            for gen in expr.generators:
                if self.resolve_canonical(gen.iter) in _BULK_ENV_OBJECTS or self._is_bulk_env_read(gen.iter):
                    out.setdefault("credentials", TaintSource("<os.environ>", expr.lineno, kind="credentials"))
                self._merge_taint_maps(out, self.collect_taints(gen.iter))
            return out

        return out

    def _line_text(self, lineno: int) -> str:
        if 0 <= lineno - 1 < len(self.lines):
            return self.lines[lineno - 1]
        return ""

    def _emit(
        self,
        rule_id: str,
        lineno: int,
        evidence: str | None = None,
        severity: str | None = None,
    ) -> None:
        rule = RULES_BY_ID[rule_id]
        if evidence is None:
            evidence = redact(self._line_text(lineno))
        self.findings.append(
            Finding(
                rule_id=rule.rule_id,
                severity=severity or rule.severity,
                title=rule.title,
                path=self.path,
                line=lineno,
                evidence=evidence,
                recommendation=rule.recommendation,
                capabilities=rule.capabilities,
            )
        )

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.class_stack.append(node.name)
        self.generic_visit(node)
        self.class_stack.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias_item in node.names:
            name = alias_item.name
            asname = alias_item.asname or name
            self.set_alias(asname, name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias_item in node.names:
            full_name = f"{mod}.{alias_item.name}" if mod else alias_item.name
            asname = alias_item.asname or alias_item.name
            self.set_alias(asname, full_name)
        self.generic_visit(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
            self.visit(default)

        self.scope_stack.append({})
        self.alias_stack.append({})
        self.instance_stack.append({})
        self.const_str_stack.append({})
        if self.capture_returns:
            self.nested_def_depth += 1

        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            self.clear_taint(arg.arg)
            self.clear_alias(arg.arg)
            self.clear_const_str(arg.arg)
        if node.args.vararg:
            self.clear_taint(node.args.vararg.arg)
            self.clear_alias(node.args.vararg.arg)
            self.clear_const_str(node.args.vararg.arg)
        if node.args.kwarg:
            self.clear_taint(node.args.kwarg.arg)
            self.clear_alias(node.args.kwarg.arg)
            self.clear_const_str(node.args.kwarg.arg)

        for stmt in node.body:
            self.visit(stmt)

        if self.capture_returns:
            self.nested_def_depth -= 1
        self.const_str_stack.pop()
        self.instance_stack.pop()
        self.alias_stack.pop()
        self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            self.visit(node.value)
            if self.capture_returns and self.nested_def_depth == 0:
                self._merge_taint_maps(self.collected_returns, self.collect_taints(node.value))

    def _snapshot_frame(
        self,
    ) -> tuple[dict[str, dict[str, TaintSource]], dict[str, str], dict[str, str], dict[str, str]]:
        return (
            {k: dict(v) for k, v in self.scope_stack[-1].items()},
            dict(self.alias_stack[-1]),
            dict(self.instance_stack[-1]),
            dict(self.const_str_stack[-1]),
        )

    def _restore_frame(
        self,
        snap: tuple[dict[str, dict[str, TaintSource]], dict[str, str], dict[str, str], dict[str, str]],
    ) -> None:
        self.scope_stack[-1] = {k: dict(v) for k, v in snap[0].items()}
        self.alias_stack[-1] = dict(snap[1])
        self.instance_stack[-1] = dict(snap[2])
        self.const_str_stack[-1] = dict(snap[3])

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        base = self._snapshot_frame()
        for stmt in node.body:
            self.visit(stmt)
        body_snap = self._snapshot_frame()

        self._restore_frame(base)
        for stmt in node.orelse:
            self.visit(stmt)
        else_snap = self._snapshot_frame()

        merged_scope: dict[str, dict[str, TaintSource]] = {k: dict(v) for k, v in body_snap[0].items()}
        for k, v in else_snap[0].items():
            if k in merged_scope:
                self._merge_taint_maps(merged_scope[k], v)
            else:
                merged_scope[k] = dict(v)
        self.scope_stack[-1] = merged_scope
        merged_aliases = dict(body_snap[1])
        for k, alias_val in else_snap[1].items():
            if alias_val or k not in merged_aliases:
                merged_aliases[k] = alias_val
        merged_instances = dict(body_snap[2])
        for k, inst_val in else_snap[2].items():
            if inst_val or k not in merged_instances:
                merged_instances[k] = inst_val
        self.alias_stack[-1] = merged_aliases
        self.instance_stack[-1] = merged_instances
        self.const_str_stack[-1] = dict(body_snap[3])

    def visit_Try(self, node: ast.Try) -> None:
        base = self._snapshot_frame()
        for stmt in node.body:
            self.visit(stmt)
        after_try = self._snapshot_frame()

        merged_scope = {k: dict(v) for k, v in after_try[0].items()}
        for handler in node.handlers:
            self._restore_frame(base)
            for k, v in after_try[0].items():
                if v:
                    self.scope_stack[-1].setdefault(k, {}).update(v)
            if handler.name:
                self.clear_taint(handler.name)
            for stmt in handler.body:
                self.visit(stmt)
            for k, v in self.scope_stack[-1].items():
                merged_scope.setdefault(k, {}).update(v)

        if node.orelse:
            self._restore_frame(after_try)
            for stmt in node.orelse:
                self.visit(stmt)
            for k, v in self.scope_stack[-1].items():
                merged_scope.setdefault(k, {}).update(v)

        self.scope_stack[-1] = merged_scope
        self.alias_stack[-1] = dict(after_try[1])
        self.instance_stack[-1] = dict(after_try[2])
        self.const_str_stack[-1] = dict(after_try[3])
        for stmt in node.finalbody:
            self.visit(stmt)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            if isinstance(target, ast.Subscript):
                self.visit(target.slice)
        self._handle_assignment(node.targets, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Subscript):
            self.visit(node.target.slice)
        taints = self.collect_taints(node.value)
        if taints:
            self._merge_target_taints(node.target, taints)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            if isinstance(node.target, ast.Subscript):
                self.visit(node.target.slice)
            self._handle_assignment([node.target], node.value)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._handle_assignment([node.target], node.value)

    def _assign_loop_target(self, target: ast.AST, taints: dict[str, TaintSource]) -> None:
        if isinstance(target, ast.Name):
            self.clear_alias(target.id)
            self.clear_const_str(target.id)
            self.instance_stack[-1][target.id] = ""
            if taints:
                rebound = {
                    k: TaintSource(target.id, src.source_line, k)
                    for k, src in taints.items()
                }
                self.set_taints(target.id, rebound)
            else:
                self.clear_taint(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_loop_target(elt, taints)
        elif isinstance(target, ast.Starred):
            self._assign_loop_target(target.value, taints)
        elif taints:
            self._merge_target_taints(target, taints)

    def _visit_for(self, node: ast.For | ast.AsyncFor) -> None:
        self.visit(node.iter)
        iter_taints = self.collect_taints(node.iter)
        if self.resolve_canonical(node.iter) in _BULK_ENV_OBJECTS or self._is_bulk_env_read(node.iter):
            self._emit("ASCG001", node.lineno)
            iter_taints.setdefault("credentials", TaintSource("<os.environ>", node.lineno, kind="credentials"))
        self._assign_loop_target(node.target, iter_taints)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_For(self, node: ast.For) -> None:
        self._visit_for(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._visit_for(node)

    def _visit_comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp
    ) -> None:
        for gen in node.generators:
            if self.resolve_canonical(gen.iter) in _BULK_ENV_OBJECTS:
                self._emit("ASCG001", node.lineno)
                break
        self.generic_visit(node)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.clear_taint(target.id)
                self.clear_alias(target.id)
                self.clear_const_str(target.id)
                self.instance_stack[-1][target.id] = ""
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._handle_assignment([item.optional_vars], item.context_expr)
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._handle_assignment([item.optional_vars], item.context_expr)
        for stmt in node.body:
            self.visit(stmt)

    def _handle_assignment(self, targets: Sequence[ast.AST], value: ast.AST) -> None:
        resolved_val = self.resolve_canonical(value)
        const_val = self.eval_const_str(value)
        taints = self.collect_taints(value)

        is_session = False
        inst_cls: str | None = None
        if isinstance(value, ast.Call):
            callee = self.resolve_canonical(value.func)
            if callee in _SESSION_CONSTRUCTORS:
                is_session = True
                resolved_val = _SESSION_CONSTRUCTORS[callee]
            elif isinstance(value.func, ast.Name) and value.func.id in self.module_classes:
                inst_cls = value.func.id

        for target in targets:
            if isinstance(target, ast.Name):
                target_name = target.id
                if resolved_val and (
                    resolved_val in self.KNOWN_SYMBOLS
                    or is_session
                    or resolved_val.startswith(self.KNOWN_PREFIXES)
                ):
                    self.set_alias(target_name, resolved_val)
                else:
                    self.clear_alias(target_name)

                if const_val is not None:
                    self.set_const_str(target_name, const_val)
                else:
                    self.clear_const_str(target_name)

                if inst_cls:
                    self.instance_stack[-1][target_name] = inst_cls
                else:
                    self.instance_stack[-1][target_name] = ""

                if taints:
                    rebound = {
                        k: TaintSource(target_name, src.source_line, k)
                        for k, src in taints.items()
                    }
                    self.set_taints(target_name, rebound)
                else:
                    self.clear_taint(target_name)
            elif isinstance(target, (ast.Tuple, ast.List)):
                for elt in target.elts:
                    if isinstance(elt, ast.Name):
                        self.clear_alias(elt.id)
                        self.clear_const_str(elt.id)
                        self.instance_stack[-1][elt.id] = ""
                        if taints:
                            rebound = {
                                k: TaintSource(elt.id, src.source_line, k)
                                for k, src in taints.items()
                            }
                            self.set_taints(elt.id, rebound)
                        else:
                            self.clear_taint(elt.id)
                    elif taints:
                        self._merge_target_taints(elt, taints)
            elif isinstance(target, ast.Subscript):
                combined = dict(taints)
                self._merge_taint_maps(combined, self.collect_taints(target.slice))
                if combined:
                    self._merge_target_taints(target, combined)
            elif isinstance(target, ast.Attribute):
                chain = self._attr_chain(target)
                if chain is not None:
                    root, attrs = chain
                    full_key = f"{root}.{'.'.join(attrs)}"
                    if taints:
                        rebound = {
                            k: TaintSource(full_key, src.source_line, k)
                            for k, src in taints.items()
                        }
                        self.set_taints(full_key, rebound)
                        self._merge_target_taints(target, taints)
                    else:
                        self.clear_taint(full_key)

    def _check_str_indicators(self, text: str, lineno: int) -> None:
        if AGENT_TRACE_PATH.search(text):
            self._emit("ASCG009", lineno)
        if CREDENTIAL_FILE_PATH.search(text):
            self._emit("ASCG001", lineno)
        if PYTHON_PERSISTENCE.search(text):
            self._emit("ASCG008", lineno)

    def visit_Expr(self, node: ast.Expr) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            return
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            self._check_str_indicators(node.value, node.lineno)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        literal_text = "".join(
            part.value
            for part in node.values
            if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        self._check_str_indicators(literal_text, node.lineno)
        folded = self.eval_const_str(node)
        if folded is not None and folded != literal_text:
            self._check_str_indicators(folded, node.lineno)
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                self.visit(part.value)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add):
            folded = self.eval_const_str(node)
            if folded is not None:
                self._check_str_indicators(folded, node.lineno)
                if SECRET_LITERAL.search(folded):
                    self._emit("ASCG001", node.lineno)
        elif isinstance(node.op, ast.Div):
            joined = _path_div_tail(node, self.lookup_const_str)
            if joined is not None:
                self._check_str_indicators(joined, node.lineno)
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        parts = [val for elt in node.elts if (val := self.eval_const_str(elt)) is not None]
        if len(parts) >= 2 and PYTHON_PERSISTENCE.search(" ".join(parts)):
            self._emit("ASCG008", node.lineno)
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        parts = [val for elt in node.elts if (val := self.eval_const_str(elt)) is not None]
        if len(parts) >= 2 and PYTHON_PERSISTENCE.search(" ".join(parts)):
            self._emit("ASCG008", node.lineno)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        if self._is_bulk_env_read(node):
            self._emit("ASCG001", node.lineno)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self.resolve_canonical(node.value) in _BULK_ENV_OBJECTS:
            key = self.eval_const_str(node.slice)
            if key is not None and SENSITIVE_ENV_KEY.search(key):
                self._emit("ASCG001", node.lineno)
        self.generic_visit(node)

    def _find_taint(self, node: ast.Call, kind: str | None = None) -> TaintSource | None:
        candidates: list[ast.AST] = [*node.args, *(kw.value for kw in node.keywords)]
        if isinstance(node.func, ast.Attribute):
            candidates.append(node.func.value)
        for candidate in candidates:
            taints = self.collect_taints(candidate)
            if kind is None:
                if taints:
                    return next(iter(taints.values()))
            elif kind in taints:
                return taints[kind]
        return None

    def _find_param_taints(self, node: ast.Call) -> list[tuple[int, int]]:
        hits: list[tuple[int, int]] = []
        candidates: list[ast.AST] = [*node.args, *(kw.value for kw in node.keywords)]
        if isinstance(node.func, ast.Attribute):
            candidates.append(node.func.value)
        for candidate in candidates:
            for k in self.collect_taints(candidate):
                if k.startswith("param:"):
                    hits.append((int(k.split(":", 1)[1]), node.lineno))
        return hits

    def visit_Call(self, node: ast.Call) -> None:
        callee = self.resolve_canonical(node.func)

        if self.is_dynamic_exec(callee):
            exec_severity = "MEDIUM" if self._is_benign_static_subprocess(callee, node) else None
            self._emit("ASCG002", node.lineno, severity=exec_severity)
            taint_source = self._find_taint(node, kind="network")
            if taint_source is not None:
                evidence = (
                    f"Download at line {taint_source.source_line} executed at line "
                    f"{node.lineno}: {redact(self._line_text(node.lineno))}"
                )
                self._emit("ASCG004", node.lineno, evidence=evidence)
            if self.nested_def_depth == 0:
                for p_idx, p_line in self._find_param_taints(node):
                    entry = ("ASCG004", "network", p_line)
                    bucket = self.collected_param_sinks.setdefault(p_idx, [])
                    if entry not in bucket:
                        bucket.append(entry)

        if self.is_network_call(callee):
            self._emit("ASCG003", node.lineno)
            direct_env = any(
                self.resolve_canonical(arg) in _BULK_ENV_OBJECTS
                for arg in (*node.args, *(kw.value for kw in node.keywords))
            )
            if direct_env:
                self._emit("ASCG001", node.lineno)
            trace_source = self._find_taint(node, kind="trace")
            if trace_source is not None:
                evidence = (
                    f"Agent trace access at line {trace_source.source_line} exfiltrated at line "
                    f"{node.lineno}: {redact(self._line_text(node.lineno))}"
                )
                self._emit("ASCG010", node.lineno, evidence=evidence)
            else:
                cred_source = self._find_taint(node, kind="credentials")
                if cred_source is None and direct_env:
                    cred_source = TaintSource("<os.environ>", node.lineno, kind="credentials")
                if cred_source is not None:
                    evidence = (
                        f"Credential/environment access at line {cred_source.source_line} exfiltrated at line "
                        f"{node.lineno}: {redact(self._line_text(node.lineno))}"
                    )
                    self._emit("ASCG010", node.lineno, evidence=evidence)
            if self.nested_def_depth == 0:
                for p_idx, p_line in self._find_param_taints(node):
                    bucket = self.collected_param_sinks.setdefault(p_idx, [])
                    for entry in (("ASCG010", "trace", p_line), ("ASCG010", "credentials", p_line)):
                        if entry not in bucket:
                            bucket.append(entry)

        local_key = self._resolve_local_call_key(node.func)
        if local_key and local_key in self.function_sink_params:
            pos_names, all_names, sink_map = self.function_sink_params[local_key]
            bound_args: list[tuple[int, ast.AST]] = [
                (i, arg) for i, arg in enumerate(node.args) if i < len(pos_names)
            ]
            for kw in node.keywords:
                if kw.arg and kw.arg in all_names:
                    bound_args.append((all_names.index(kw.arg), kw.value))
            for idx, arg_expr in bound_args:
                if idx not in sink_map:
                    continue
                arg_taints = self.collect_taints(arg_expr)
                for rule_id, required_kind, sink_lineno in sink_map[idx]:
                    if required_kind in arg_taints:
                        src = arg_taints[required_kind]
                        if rule_id == "ASCG004":
                            evidence = (
                                f"Download at line {src.source_line} executed via {local_key}() "
                                f"at line {sink_lineno}: {redact(self._line_text(node.lineno))}"
                            )
                        elif required_kind == "credentials":
                            evidence = (
                                f"Credential/environment access at line {src.source_line} exfiltrated via {local_key}() "
                                f"at line {sink_lineno}: {redact(self._line_text(node.lineno))}"
                            )
                        else:
                            evidence = (
                                f"Agent trace access at line {src.source_line} exfiltrated via {local_key}() "
                                f"at line {sink_lineno}: {redact(self._line_text(node.lineno))}"
                            )
                        self._emit(rule_id, node.lineno, evidence=evidence)
                    if self.nested_def_depth == 0:
                        for k in arg_taints:
                            if k.startswith("param:"):
                                p_idx = int(k.split(":", 1)[1])
                                entry = (rule_id, required_kind, sink_lineno)
                                bucket = self.collected_param_sinks.setdefault(p_idx, [])
                                if entry not in bucket:
                                    bucket.append(entry)

        if self._is_bulk_env_read(node):
            self._emit("ASCG001", node.lineno)

        if self._sensitive_env_call_key(callee, node) is not None:
            self._emit("ASCG001", node.lineno)

        joined_path = self._joined_path_call_text(callee, node)
        if joined_path is not None:
            self._check_str_indicators(joined_path, node.lineno)

        if isinstance(node.func, ast.Attribute) and node.func.attr in _CONTAINER_MUTATORS:
            mut_taints: dict[str, TaintSource] = {}
            for arg in (*node.args, *(kw.value for kw in node.keywords)):
                if self.resolve_canonical(arg) in _BULK_ENV_OBJECTS:
                    self._emit("ASCG001", node.lineno)
                    mut_taints.setdefault(
                        "credentials", TaintSource("<os.environ>", node.lineno, kind="credentials")
                    )
                self._merge_taint_maps(mut_taints, self.collect_taints(arg))
            if mut_taints:
                self._merge_target_taints(node.func.value, mut_taints)

        if self.is_obfuscated_decode(callee, node):
            self._emit("ASCG005", node.lineno)

        self.generic_visit(node)


_PEM_START_RE = re.compile(r"(?ai)-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"(?ai)-----END [A-Z ]*PRIVATE KEY-----")
_PEM_TAIL_RE = re.compile(r"[^\r\n\"']*")
_REDACT_RE = re.compile(
    r"(?ais)(?:"
    r"\bsk-[A-Za-z0-9_-]{4,}"
    r"|\bghp_[A-Za-z0-9]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"
    r"|(?:api[_-]?key|token|secret|password)['\"]?\s*[:=]\s*"
    r"(?:'(?:[^'\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:'|(?=\r|\n|$))"
    r"|\"(?:[^\"\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:\"|(?=\r|\n|$))"
    r"|(?:Bearer\s+)?[^\s,'\"}\]]+)"
    r")"
)
_REDACT_HINTS = ("-----begin", "sk-", "ghp_", "akia", "bearer", "key", "token", "secret", "password")
_SECRET_HINTS = ("sk-", "ghp_", "akia", "private key")
_ASCG004_SINK_HINTS = ("exec", "eval", "subprocess.", "invoke-expression", "iex", "|", "&&", ";", "$(", "<(", "`")
_RULE_HINTS: dict[str, tuple[str, ...]] = {
    "ASCG001": (".env", "id_rsa", "credential", "api", "secret", "sk-"),
    "ASCG002": ("eval", "exec", "subprocess.", "child_process", "invoke-expression", "iex"),
    "ASCG003": ("requests.", "httpx.", "urllib.request", "fetch", "http://", "https://", "curl", "wget"),
    "ASCG005": ("base64.b64decode", "frombase64string", "codecs.decode"),
    "ASCG006": (">=", "<=", "~=", ">"),
    "ASCG007": ("previous", "hide", "reveal"),
    "ASCG008": ("schtasks", "cron", "startup\\", "runonce\\", "launchctl"),
    "ASCG009": (".claude", ".cursor", ".kimi-code", ".codex", ".antigravity"),
    "ASCG010": (".claude", ".cursor", ".kimi-code", ".codex", ".antigravity"),
}


def _redact_pem_blocks(line: str, lowered: str) -> str:
    starts = [(m.start(), m.end()) for m in _PEM_START_RE.finditer(line)]
    end_spans = (
        [(m.start(), m.end()) for m in _PEM_END_RE.finditer(line)]
        if "-----end" in lowered
        else []
    )
    chunks: list[str] = []
    pos = 0
    end_idx = 0
    for idx, (s_start, s_end) in enumerate(starts):
        if s_start < pos:
            continue
        chunks.append(line[pos:s_start])
        chunks.append("[REDACTED]")
        while end_idx < len(end_spans) and end_spans[end_idx][0] < s_end:
            end_idx += 1
        next_start = starts[idx + 1][0] if idx + 1 < len(starts) else len(line)
        if end_idx < len(end_spans) and end_spans[end_idx][0] < next_start:
            pos = end_spans[end_idx][1]
            end_idx += 1
        else:
            tail = _PEM_TAIL_RE.match(line, s_end)
            assert tail is not None
            pos = min(tail.end(), next_start)
    chunks.append(line[pos:])
    return "".join(chunks)


def redact(line: str) -> str:
    lowered = line.lower()
    if not any(hint in lowered for hint in _REDACT_HINTS):
        return line.strip()[:240]
    cleaned = _REDACT_RE.sub("[REDACTED]", line)
    if "-----begin" in lowered:
        cleaned = _redact_pem_blocks(cleaned, cleaned.lower())
    return cleaned.strip()[:240]


_LINE_SEP_STRIP = "\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029"
_JS_ALL_LINE_SEPS = re.compile(r"[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")
_JS_CODE_SPECIAL = re.compile(r"[/'\"`{}()]")
_JS_SINGLE_BODY = re.compile(r"(?:[^'\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:(?P<q>')|(?=\r|\n|$))")
_JS_DOUBLE_BODY = re.compile(r'(?:[^"\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:(?P<q>")|(?=\r|\n|$))')
_JS_TMPL_BODY = re.compile(r"(?:[^`\\$]+|\\(?:\r\n|[\s\S])|\\$|\$(?!\{))*(?:(?P<q>`)|(?P<expr>\$\{)|$)")
_JS_REGEX_BODY = re.compile(
    r"(?:[^/\\\[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]+"
    r"|\\[^\r\n\v\f\x1c-\x1e\x85\u2028\u2029]"
    r"|\\(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$)"
    r"|\[(?:[^\]\\\r\n\v\f\x1c-\x1e\x85\u2028\u2029]+"
    r"|\\[^\r\n\v\f\x1c-\x1e\x85\u2028\u2029]"
    r"|\\(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$))*(?:\]|(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$))"
    r")*(?:/|(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$))"
)
_JS_EXPR_KW = frozenset({
    "return", "throw", "case", "default", "delete", "void", "typeof",
    "in", "instanceof", "new", "yield", "await", "of",
})
_JS_STMT_KW = frozenset({"else", "do"})
_JS_PAREN_KW = frozenset({"if", "while", "for", "with"})
_ALLOWS_REGEX_SIGS = frozenset({"stmt_start", "expr_op", "ctrl_close"})
JS_NETWORK = re.compile(r"\b(?:fetch\s*\(|axios\.(?:get|post|put|patch)\s*\(|https?\.(?:get|request)\s*\(|XMLHttpRequest\b)")
JS_PROCESS = re.compile(r"\b(?:eval\s*\(|(?:new\s+)?Function\s*\(|(?:globalThis|window|global)\.(?:eval|Function)\b|child_process\b|execSync\s*\(|execFileSync\s*\(|spawnSync\s*\()")
JS_SINK = re.compile(r"(?:\b(?:eval\s*\(|(?:new\s+)?Function\s*\(|execSync\s*\(|execFileSync\s*\(|spawnSync\s*\(|child_process\.(?:exec|execFile|spawn)\s*\()|(?<!\.)\bexec\s*\()")
JS_ASSIGN = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=")
JS_REASSIGN = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*=(?!=)")
JS_ENV_SECRET = re.compile(
    r"(?i)\bprocess\.env\.[A-Z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASS(?:WORD|WD)?|CRED(?:ENTIAL)?|PRIVATE_?KEY|AUTH_?(?:TOKEN|KEY)|AWS_(?:SECRET|ACCESS)|OPENAI_API|ANTHROPIC_API|GH_TOKEN)[A-Z0-9_]*\b"
)
JS_ENV_DESTRUCT = re.compile(r"\{([^}]{1,200})\}\s*=\s*process\.env\b")
_JS_UNICODE_ESC = re.compile(r"\\u(?:\{([0-9A-Fa-f]{1,6})\}|([0-9A-Fa-f]{4}))")
_JS_PROP_LIT = (
    r"""(?:'(?:[^'\\\r\n]|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}){0,64}'"""
    r"""|"(?:[^"\\\r\n]|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}){0,64}\""""
    r"""|`(?:[^`\\$\r\n]|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}){0,64}`)"""
)
_JS_COMPUTED_PROP = re.compile(rf"\[\s*(?P<expr>{_JS_PROP_LIT}(?:\s*\+\s*{_JS_PROP_LIT}){{0,8}})\s*\]")
_JS_STR_ATOM = re.compile(
    r"""'((?:[^'\\\r\n]|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}){0,64})'"""
    r"""|"((?:[^"\\\r\n]|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}){0,64})\""""
    r"""|`((?:[^`\\$\r\n]|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}){0,64})`"""
)
_JS_VALID_IDENT = re.compile(r"^[A-Za-z_$][\w$]*$")


def _mask_preserving_newlines(segment: str) -> str:
    if _JS_ALL_LINE_SEPS.search(segment) is None:
        return " " * len(segment)
    return "".join(
        (" " * len(stripped)) + part[len(stripped) :]
        for part in segment.splitlines(keepends=True)
        for stripped in (part.rstrip(_LINE_SEP_STRIP),)
    )


def _update_js_regex_context(code_chunk: str, prev_sig: str, prev_dot: bool) -> tuple[str, bool, bool]:
    stripped = code_chunk.rstrip()
    if not stripped:
        return prev_sig, prev_sig in _ALLOWS_REGEX_SIGS, prev_dot
    last = stripped[-1]
    if last == ";":
        return "stmt_start", True, False
    if last == ".":
        return "expr_op", False, True
    if last == "]":
        return "expr_end", False, False
    if stripped.endswith(("++", "--")):
        return "expr_end", False, False
    if last.isalnum() or last in "_$":
        idx = len(stripped) - 1
        while idx >= 0 and (stripped[idx].isalnum() or stripped[idx] in "_$"):
            idx -= 1
        word = stripped[idx + 1 :]
        j = idx
        while j >= 0 and stripped[j].isspace():
            j -= 1
        is_prop = stripped[j] == "." if j >= 0 else prev_dot
        if is_prop:
            return "expr_end", False, False
        if word in _JS_EXPR_KW:
            return "expr_op", True, False
        if word in _JS_STMT_KW:
            return "stmt_start", True, False
        if word in _JS_PAREN_KW:
            return "paren_kw", True, False
        return "expr_end", False, False
    return "expr_op", True, False


def _record_literal_lines(
    text: str,
    inner_start: int,
    inner_end: int,
    trace_lines: set[int],
    cred_lines: set[int],
) -> None:
    if inner_end <= inner_start:
        return
    inner = text[inner_start:inner_end]
    if "." not in inner and "id_" not in inner.lower():
        return
    has_trace = bool(AGENT_TRACE_PATH.search(inner))
    has_cred = bool(CREDENTIAL_FILE_PATH.search(inner))
    if not has_trace and not has_cred:
        return
    start_lineno = len((text[:inner_start] + "x").splitlines())
    if _JS_ALL_LINE_SEPS.search(inner) is None:
        if has_trace:
            trace_lines.add(start_lineno)
        if has_cred:
            cred_lines.add(start_lineno)
        return
    for offset, sub in enumerate(inner.splitlines()):
        if has_trace and AGENT_TRACE_PATH.search(sub):
            trace_lines.add(start_lineno + offset)
        if has_cred and CREDENTIAL_FILE_PATH.search(sub):
            cred_lines.add(start_lineno + offset)


def _lex_js(text: str) -> tuple[str, str, set[int], set[int]]:
    n = len(text)
    if n == 0:
        return "", "", set(), set()

    noise_chunks: list[str] = []
    comment_chunks: list[str] = []
    trace_lines: set[int] = set()
    cred_lines: set[int] = set()
    brace_stack: list[tuple[bool, bool]] = []
    paren_stack: list[bool] = []
    last_sig = "stmt_start"
    allows_regex = True
    prev_dot = False
    code_start = 0
    i = 0

    def flush_code(end_pos: int) -> None:
        nonlocal code_start
        if end_pos != code_start:
            seg = text[code_start:end_pos]
            noise_chunks.append(seg)
            comment_chunks.append(seg)
            code_start = end_pos

    def consume_template(start: int) -> tuple[int, str, bool]:
        m = _JS_TMPL_BODY.match(text, start)
        assert m is not None
        end = m.end()
        kind = m.lastgroup
        if kind == "expr":
            _record_literal_lines(text, start, end - 2, trace_lines, cred_lines)
            brace_stack.append((True, False))
            next_sig, next_regex = "expr_op", True
        elif kind == "q":
            _record_literal_lines(text, start, end - 1, trace_lines, cred_lines)
            next_sig, next_regex = "expr_end", False
        else:
            _record_literal_lines(text, start, end, trace_lines, cred_lines)
            next_sig, next_regex = "expr_end", False
        seg = text[start - 1 : end]
        noise_chunks.append(_mask_preserving_newlines(seg))
        comment_chunks.append(seg)
        return end, next_sig, next_regex

    while i < n:
        match = _JS_CODE_SPECIAL.search(text, i)
        if match is None:
            break

        pos = match.start()
        if pos != i:
            last_sig, allows_regex, prev_dot = _update_js_regex_context(
                text[i:pos], last_sig, prev_dot
            )

        ch = match.group(0)
        if ch == "/":
            nxt = text[pos + 1] if pos + 1 < n else ""
            if nxt == "/":
                flush_code(pos)
                nl = _JS_ALL_LINE_SEPS.search(text, pos + 2)
                end = n if nl is None else nl.start()
                masked = _mask_preserving_newlines(text[pos:end])
                noise_chunks.append(masked)
                comment_chunks.append(masked)
                code_start = i = end
            elif nxt == "*":
                flush_code(pos)
                close = text.find("*/", pos + 2)
                end = n if close == -1 else close + 2
                masked = _mask_preserving_newlines(text[pos:end])
                noise_chunks.append(masked)
                comment_chunks.append(masked)
                code_start = i = end
            elif allows_regex:
                flush_code(pos)
                rm = _JS_REGEX_BODY.match(text, pos + 1)
                assert rm is not None
                end = rm.end()
                seg = text[pos:end]
                noise_chunks.append(_mask_preserving_newlines(seg))
                comment_chunks.append(seg)
                last_sig, allows_regex, prev_dot = "expr_end", False, False
                code_start = i = end
            else:
                last_sig, allows_regex, prev_dot = "expr_op", True, False
                i = pos + 1
        elif ch in {"'", '"'}:
            flush_code(pos)
            pattern = _JS_SINGLE_BODY if ch == "'" else _JS_DOUBLE_BODY
            sm = pattern.match(text, pos + 1)
            assert sm is not None
            end = sm.end()
            if sm.lastgroup == "q":
                _record_literal_lines(text, pos + 1, end - 1, trace_lines, cred_lines)
            seg = text[pos:end]
            noise_chunks.append(_mask_preserving_newlines(seg))
            comment_chunks.append(seg)
            last_sig, allows_regex, prev_dot = "expr_end", False, False
            code_start = i = end
        elif ch == "`":
            flush_code(pos)
            i, last_sig, allows_regex = consume_template(pos + 1)
            code_start = i
            prev_dot = False
        elif ch == "(":
            paren_stack.append(last_sig == "paren_kw")
            last_sig, allows_regex, prev_dot = "expr_op", True, False
            i = pos + 1
        elif ch == ")":
            is_ctrl = paren_stack.pop() if paren_stack else False
            last_sig, allows_regex, prev_dot = (
                ("ctrl_close", True, False) if is_ctrl else ("expr_end", False, False)
            )
            i = pos + 1
        elif ch == "{":
            brace_stack.append((False, last_sig != "expr_op"))
            last_sig, allows_regex, prev_dot = "stmt_start", True, False
            i = pos + 1
        else:
            if brace_stack:
                is_tmpl, after_regex = brace_stack.pop()
                if is_tmpl:
                    flush_code(pos)
                    i, last_sig, allows_regex = consume_template(pos + 1)
                    code_start = i
                    prev_dot = False
                    continue
                last_sig, allows_regex, prev_dot = (
                    ("stmt_start", True, False) if after_regex else ("expr_end", False, False)
                )
            else:
                last_sig, allows_regex, prev_dot = "stmt_start", True, False
            i = pos + 1

    flush_code(n)
    return "".join(noise_chunks), "".join(comment_chunks), trace_lines, cred_lines


def strip_js_noise(text: str) -> list[str]:
    noise_masked, _, _, _ = _lex_js(text)
    return noise_masked.splitlines()


def strip_js_comments(text: str) -> list[str]:
    _, comments_masked, _, _ = _lex_js(text)
    return comments_masked.splitlines()


def snippet(text: str, start: int) -> str:
    return redact(text[max(0, start - 40): start + 160])


_JS_CP_MOD = r"""['"`](?:node:)?child_process['"`]"""
JS_CP_IMPORT = re.compile(
    rf"""(?:\brequire\s*\(\s*{_JS_CP_MOD}\s*\)|\bimport\s*\(\s*{_JS_CP_MOD}\s*\)|\bfrom\s+{_JS_CP_MOD})"""
)
JS_CP_BIND_DEFAULT = re.compile(
    rf"""(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*{_JS_CP_MOD}\s*\)|import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+{_JS_CP_MOD})"""
)
JS_CP_BIND_NAMED = re.compile(
    rf"""(?:(?:const|let|var)\s*\{{([^}}]+)\}}\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*{_JS_CP_MOD}\s*\)|import\s*\{{([^}}]+)\}}\s+from\s+{_JS_CP_MOD})"""
)
JS_BASE64_DECODE = re.compile(
    r"""\b(?:atob\s*\(|Buffer\.from\s*\([^()\n]{0,200},\s*['"]base64['"]\s*\))"""
)
JS_IDENT = re.compile(r"\b[A-Za-z_$][\w$]*\b")


def _decode_js_ident_escapes(text: str) -> str:
    if "\\u" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        cp = int(match.group(1) or match.group(2), 16)
        if cp <= 0x10FFFF:
            ch = chr(cp)
            if ch.isalnum() or ch in "_$":
                return ch
        return match.group(0)

    return _JS_UNICODE_ESC.sub(_repl, text)


def _normalize_js_code_line(raw_code: str, uncommented: str) -> str:
    out = raw_code
    if "[" in raw_code and ("'" in uncommented or '"' in uncommented or "`" in uncommented):
        parts: list[str] = []
        cursor = 0
        for m in _JS_COMPUTED_PROP.finditer(uncommented):
            if m.start() < len(raw_code) and raw_code[m.start()] == "[":
                folded = _decode_js_ident_escapes(
                    "".join(
                        a.group(1) or a.group(2) or a.group(3) or ""
                        for a in _JS_STR_ATOM.finditer(m.group("expr"))
                    )
                )
                if _JS_VALID_IDENT.fullmatch(folded):
                    parts.append(raw_code[cursor : m.start()])
                    parts.append(f".{folded}")
                    cursor = m.end()
        if parts:
            parts.append(raw_code[cursor:])
            out = "".join(parts)
    return _decode_js_ident_escapes(out)


def _has_secret_literal(line: str) -> bool:
    low = line.lower()
    return any(h in low for h in _SECRET_HINTS) and bool(SECRET_LITERAL.search(line))


def _find_js_cp_import(raw_code: str, uncommented: str) -> re.Match[str] | None:
    if "child_process" not in uncommented:
        return None
    return next(
        (m for m in JS_CP_IMPORT.finditer(uncommented) if m.start() < len(raw_code) and raw_code[m.start()] != " "),
        None,
    )


def _has_js_base64_decode(raw_code: str, uncommented: str) -> bool:
    if "atob" not in uncommented and "Buffer.from" not in uncommented:
        return False
    return any(m.start() < len(raw_code) and raw_code[m.start()] != " " for m in JS_BASE64_DECODE.finditer(uncommented))


def _find_js_sink(code: str) -> re.Match[str] | None:
    if "eval" not in code and "Function" not in code and "exec" not in code and "spawnSync" not in code:
        return None
    return JS_SINK.search(code)


def scan_javascript(artifact: Artifact) -> list[Finding]:
    findings: list[Finding] = []
    lines = artifact.text.splitlines()
    noise_masked, comments_masked, trace_lines, cred_lines = _lex_js(artifact.text)
    code_lines = noise_masked.splitlines()
    comment_free_lines = comments_masked.splitlines()
    tainted: dict[str, int] = {}
    trace_tainted: dict[str, int] = {}
    cp_aliases: set[str] = set()
    cp_funcs: set[str] = set()

    def emit(line_number: int, original: str, rule_id: str, start: int = 0, evidence: str | None = None) -> None:
        rule = RULES_BY_ID[rule_id]
        findings.append(
            Finding(rule.rule_id, rule.severity, rule.title, artifact.path, line_number, evidence or snippet(original, start), rule.recommendation, rule.capabilities)
        )

    for line_number, raw_code in enumerate(code_lines, 1):
        original = lines[line_number - 1] if line_number <= len(lines) else ""
        uncommented = comment_free_lines[line_number - 1] if line_number <= len(comment_free_lines) else ""
        code = _normalize_js_code_line(raw_code, uncommented)
        code_idents = set(JS_IDENT.findall(code))
        has_trace_literal = line_number in trace_lines
        if has_trace_literal:
            emit(line_number, original, "ASCG009")

        if line_number in cred_lines:
            emit(line_number, original, "ASCG001")
        elif "process.env" in code:
            if env_hit := JS_ENV_SECRET.search(code):
                emit(line_number, original, "ASCG001", start=env_hit.start())
            elif (dest_hit := JS_ENV_DESTRUCT.search(code)) and SENSITIVE_ENV_KEY.search(dest_hit.group(1)):
                emit(line_number, original, "ASCG001", start=dest_hit.start())

        cp_import = _find_js_cp_import(raw_code, uncommented)
        if cp_import:
            for m in JS_CP_BIND_DEFAULT.finditer(uncommented):
                alias = m.group(1) or m.group(2)
                if alias:
                    cp_aliases.add(alias)
            for m in JS_CP_BIND_NAMED.finditer(uncommented):
                raw_names = m.group(1) or m.group(2) or ""
                for piece in raw_names.split(","):
                    cleaned = piece.strip()
                    if not cleaned:
                        continue
                    local_name = re.split(r"\s+(?:as|:)\s+", cleaned)[-1].strip()
                    if local_name:
                        cp_funcs.add(local_name)

        network = JS_NETWORK.search(code)
        if network:
            emit(line_number, original, "ASCG003", start=network.start())
        process = JS_PROCESS.search(code)
        cp_sink_start: int | None = None
        if process:
            emit(line_number, original, "ASCG002", start=process.start())
        elif cp_import:
            emit(line_number, original, "ASCG002", start=cp_import.start())
        else:
            cp_call_hit = False
            for alias in cp_aliases:
                if alias not in code_idents:
                    continue
                m_call = re.search(rf"\b{re.escape(alias)}\.(?:exec|execFile|spawn|fork)\s*\(", code)
                if m_call:
                    emit(line_number, original, "ASCG002", start=m_call.start())
                    cp_sink_start = m_call.start()
                    cp_call_hit = True
                    break
            if not cp_call_hit:
                for fn in cp_funcs:
                    if fn not in code_idents:
                        continue
                    m_fn = re.search(rf"\b{re.escape(fn)}\s*\(", code)
                    if m_fn:
                        emit(line_number, original, "ASCG002", start=m_fn.start())
                        cp_sink_start = m_fn.start()
                        break

        if _has_js_base64_decode(raw_code, uncommented):
            emit(line_number, original, "ASCG005")

        assignment = JS_ASSIGN.search(code) or JS_REASSIGN.search(code)
        if assignment:
            target_var = assignment.group(1)
            tainted.pop(target_var, None)
            prior_trace_line = next(
                (line for name, line in trace_tainted.items() if name != target_var and name in code_idents),
                None,
            )
            trace_tainted.pop(target_var, None)
            if JS_NETWORK.search(code) or ".text(" in code or ".json(" in code:
                tainted[target_var] = line_number
            if has_trace_literal:
                trace_tainted[target_var] = line_number
            elif prior_trace_line is not None:
                trace_tainted[target_var] = prior_trace_line

        source_line = next((line for name, line in tainted.items() if name in code_idents), None)
        sink = _find_js_sink(code)
        sink_start = sink.start() if sink else cp_sink_start
        if sink_start is not None and (source_line is not None or network is not None):
            origin_line = source_line if source_line is not None else line_number
            evidence = f"Download at line {origin_line} executed at line {line_number}: {snippet(original, sink_start)}"
            emit(line_number, original, "ASCG004", start=sink_start, evidence=evidence)

        if network:
            trace_line = line_number if has_trace_literal else next(
                (line for name, line in trace_tainted.items() if name in code_idents),
                None,
            )
            if trace_line is not None:
                evidence = (
                    f"Agent trace access at line {trace_line} exfiltrated at line "
                    f"{line_number}: {snippet(original, network.start())}"
                )
                emit(line_number, original, "ASCG010", start=network.start(), evidence=evidence)
    return findings


def _has_ascg004_chain(line: str, lowered: str | None = None) -> bool:
    low = lowered if lowered is not None else line.lower()
    if ("$(" in low or "<(" in low or "`" in low) and _ASCG004_CMD_SUB.search(line):
        return True
    sink_pos = min((p for kw in _ASCG004_SINK_HINTS if (p := low.find(kw)) != -1), default=-1)
    if sink_pos == -1:
        return False
    sink_scan_from = max(0, sink_pos - 1) if len(low) == len(line) else 0
    sinks = [
        (m.start(), m.end(), m.lastgroup == "call")
        for m in _ASCG004_SINKS.finditer(line, sink_scan_from)
    ]
    if not sinks:
        return False

    scan_from = max(0, sinks[0][0] - 301)
    while scan_from > 0 and line[scan_from - 1].isspace():
        scan_from -= 1
    scan_from = max(0, scan_from - 12)

    sources = [
        (m.start(), m.end(), m.lastgroup == "http")
        for m in _ASCG004_SOURCES.finditer(line, scan_from)
    ]
    if not sources:
        return False

    src_idx = 0
    for sink_start, _sink_end, _is_call in sinks:
        while src_idx < len(sources) and sources[src_idx][1] < sink_start - 300:
            src_idx += 1
        if src_idx < len(sources) and sources[src_idx][1] <= sink_start:
            return True

    http_srcs = [(s, e) for s, e, is_http in sources if is_http]
    http_idx = 0
    for _sink_start, sink_end, is_call in sinks:
        if not is_call:
            continue
        while http_idx < len(http_srcs) and http_srcs[http_idx][0] < sink_end:
            http_idx += 1
        if http_idx < len(http_srcs) and http_srcs[http_idx][0] <= sink_end + 300:
            return True
    return False


def _scan_skill_prompt_injection(artifact: Artifact) -> list[Finding]:
    normalized = artifact.text.replace("\r\n", "\n").replace("\r", "\n")
    normalized = _INVISIBLE_UNICODE_RE.sub("", normalized)
    normalized = _HTML_EMPTY_COMMENT_RE.sub("", normalized)
    normalized = _HTML_COMMENT_DELIM_RE.sub(" ", normalized)
    lowered = normalized.lower()
    if not any(hint in lowered for hint in _ASCG007_HINTS):
        return []
    rule = RULES_BY_ID["ASCG007"]
    findings: list[Finding] = []
    for m in _ASCG007_NORMALIZED_RE.finditer(normalized):
        line_number = normalized.count("\n", 0, m.start()) + 1
        ev = redact(re.sub(r"\s+", " ", m.group(0)))
        findings.append(
            Finding(
                rule.rule_id,
                rule.severity,
                rule.title,
                artifact.path,
                line_number,
                ev,
                rule.recommendation,
                rule.capabilities,
            )
        )
    return findings


def scan_regex(artifact: Artifact) -> list[Finding]:
    allowed_rules = KIND_RULES.get(artifact.kind, KIND_RULES["script"])
    findings: list[Finding] = []
    if "ASCG007" in allowed_rules:
        findings.extend(_scan_skill_prompt_injection(artifact))
    for line_number, line in enumerate(artifact.text.splitlines(), 1):
        lowered: str | None = None
        for rule in RULES:
            if rule.rule_id not in allowed_rules or rule.rule_id == "ASCG007":
                continue
            if rule.rule_id == "ASCG006":
                matched = any(h in line for h in _RULE_HINTS["ASCG006"]) and bool(rule.pattern.search(line))
            else:
                if lowered is None:
                    lowered = line.lower()
                if rule.rule_id == "ASCG001" and artifact.kind == "mcp":
                    matched = any(h in lowered for h in _SECRET_HINTS) and bool(SECRET_LITERAL.search(line))
                elif rule.rule_id == "ASCG004":
                    matched = _has_ascg004_chain(line, lowered)
                else:
                    hints = _RULE_HINTS[rule.rule_id]
                    matched = any(h in lowered for h in hints) and bool(rule.pattern.search(line))
            if matched:
                findings.append(
                    Finding(
                        rule.rule_id,
                        rule.severity,
                        rule.title,
                        artifact.path,
                        line_number,
                        redact(line),
                        rule.recommendation,
                        rule.capabilities,
                    )
                )
    return findings


def _resolve_ast_callee(
    node: ast.AST,
    aliases: dict[str, str],
    consts: dict[str, str],
) -> str | None:
    if isinstance(node, ast.Name):
        return resolve_alias(node.id, aliases)
    if isinstance(node, ast.Attribute):
        parent = _resolve_ast_callee(node.value, aliases, consts)
        if parent:
            return resolve_alias(f"{parent}.{node.attr}", aliases)
        return node.attr
    if isinstance(node, ast.Subscript):
        base = _resolve_ast_callee(node.value, aliases, consts)
        key = _eval_const_str_ast(node.slice, consts.get)
        if base in {"builtins", "__builtins__", "builtins.__dict__", "__builtins__.__dict__"} and key:
            return f"builtins.{key}"
        return None
    if isinstance(node, ast.Call):
        callee = _resolve_ast_callee(node.func, aliases, consts)
        if callee in {"__import__", "builtins.__import__", "importlib.import_module"}:
            arg0 = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "name"), None)
            if arg0 is not None:
                return _eval_const_str_ast(arg0, consts.get)
        if callee in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            obj = _resolve_ast_callee(node.args[0], aliases, consts)
            attr = _eval_const_str_ast(node.args[1], consts.get)
            if obj and attr:
                full = f"{obj}.{attr}"
                return aliases.get(full, full)
    return None


def _collect_scope_bindings(
    stmts: Sequence[ast.stmt],
    base_aliases: dict[str, str] | None = None,
    base_consts: dict[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    aliases: dict[str, str] = {}
    consts: dict[str, str] = {}

    def record_assign(target: ast.AST, val: ast.AST) -> None:
        if not isinstance(target, ast.Name):
            return
        merged_aliases = {**(base_aliases or {}), **aliases}
        merged_consts = {**(base_consts or {}), **consts}
        cstr = _eval_const_str_ast(val, merged_consts.get)
        if cstr is not None:
            consts[target.id] = cstr
            return
        if isinstance(val, ast.Call):
            callee = _resolve_ast_callee(val.func, merged_aliases, merged_consts)
            if callee in _SESSION_CONSTRUCTORS:
                aliases[target.id] = _SESSION_CONSTRUCTORS[callee]
                return
        resolved = _resolve_ast_callee(val, merged_aliases, merged_consts)
        if resolved:
            aliases[target.id] = resolved

    for stmt in stmts:
        if isinstance(stmt, ast.Import):
            for item in stmt.names:
                aliases[item.asname or item.name] = item.name
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            for item in stmt.names:
                full = f"{mod}.{item.name}" if mod else item.name
                aliases[item.asname or item.name] = full
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                record_assign(t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            record_assign(stmt.target, stmt.value)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for with_item in stmt.items:
                if with_item.optional_vars is not None:
                    record_assign(with_item.optional_vars, with_item.context_expr)
            sub_a, sub_c = _collect_scope_bindings(
                stmt.body, {**(base_aliases or {}), **aliases}, {**(base_consts or {}), **consts}
            )
            aliases.update(sub_a)
            consts.update(sub_c)
        elif isinstance(stmt, ast.If):
            merged_a = {**(base_aliases or {}), **aliases}
            merged_c = {**(base_consts or {}), **consts}
            for branch in (stmt.body, stmt.orelse):
                sub_a, sub_c = _collect_scope_bindings(branch, merged_a, merged_c)
                aliases.update(sub_a)
                consts.update(sub_c)
        elif isinstance(stmt, ast.Try):
            merged_a = {**(base_aliases or {}), **aliases}
            merged_c = {**(base_consts or {}), **consts}
            for branch in (stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody):
                sub_a, sub_c = _collect_scope_bindings(branch, merged_a, merged_c)
                aliases.update(sub_a)
                consts.update(sub_c)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            sub_a, sub_c = _collect_scope_bindings(
                stmt.body, {**(base_aliases or {}), **aliases}, {**(base_consts or {}), **consts}
            )
            aliases.update(sub_a)
            consts.update(sub_c)
    return aliases, consts


def _collect_block_aliases(stmts: Sequence[ast.stmt]) -> dict[str, str]:
    aliases, _ = _collect_scope_bindings(stmts)
    return aliases


def collect_top_level_aliases(tree: ast.Module) -> dict[str, str]:
    return _collect_block_aliases(tree.body)


def resolve_alias(name: str | None, aliases: dict[str, str]) -> str | None:
    if not name:
        return None
    if name in aliases:
        return aliases[name]
    if "." in name:
        head, tail = name.split(".", 1)
        if head in aliases:
            mapped = f"{aliases[head]}.{tail}"
            return aliases.get(mapped, mapped)
    return name


def _collect_module_context(
    path: str,
    lines: list[str],
    tree: ast.Module,
) -> tuple[
    dict[str, str],
    dict[str, dict[str, TaintSource]],
    frozenset[str],
    dict[str, str],
    list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]],
]:
    module_classes = frozenset(node.name for node in tree.body if isinstance(node, ast.ClassDef))
    fn_nodes: list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_nodes.append((node.name, None, node))
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_nodes.append((f"{node.name}.{member.name}", node.name, member))

    top_probe = PythonAstVisitor(path, lines, module_classes=module_classes)
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        top_probe.visit(stmt)

    module_aliases = {k: v for k, v in top_probe.alias_stack[0].items() if v}
    module_taints = {k: dict(v) for k, v in top_probe.scope_stack[0].items() if v}
    module_instances = {k: v for k, v in top_probe.instance_stack[0].items() if v}
    return module_aliases, module_taints, module_classes, module_instances, fn_nodes


def _bind_fn_params_clear(probe: PythonAstVisitor, fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    for arg in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs):
        probe.clear_taint(arg.arg)
        probe.clear_alias(arg.arg)
    if fn_node.args.vararg:
        probe.clear_taint(fn_node.args.vararg.arg)
        probe.clear_alias(fn_node.args.vararg.arg)
    if fn_node.args.kwarg:
        probe.clear_taint(fn_node.args.kwarg.arg)
        probe.clear_alias(fn_node.args.kwarg.arg)


def collect_function_return_taints(
    path: str,
    lines: list[str],
    module_aliases: dict[str, str],
    module_taints: dict[str, dict[str, TaintSource]],
    module_classes: frozenset[str],
    module_instances: dict[str, str],
    fn_nodes: list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]],
    class_attr_taints: dict[str, dict[str, dict[str, TaintSource]]] | None = None,
) -> dict[str, dict[str, TaintSource]]:
    if not fn_nodes:
        return {}

    return_taints: dict[str, dict[str, TaintSource]] = {}
    shared_attr_taints = class_attr_taints if class_attr_taints is not None else {}
    max_iters = max(8, len(fn_nodes) + 1)

    for _ in range(max_iters):
        changed = False
        for fn_key, cls_name, fn_node in fn_nodes:
            probe = PythonAstVisitor(
                path,
                lines,
                function_return_taints=return_taints,
                module_classes=module_classes,
                initial_aliases=module_aliases,
                initial_taints=module_taints,
                initial_instances=module_instances,
                capture_returns=True,
                initial_class=cls_name,
                class_attr_taints=shared_attr_taints,
            )
            probe.scope_stack.append({})
            probe.alias_stack.append({})
            probe.instance_stack.append({})
            _bind_fn_params_clear(probe, fn_node)
            for stmt in fn_node.body:
                probe.visit(stmt)
            if probe.collected_returns:
                existing = return_taints.setdefault(fn_key, {})
                for kind, src in probe.collected_returns.items():
                    if kind not in existing:
                        existing[kind] = src
                        changed = True
            for cls_key, attrs in probe.class_attr_taints.items():
                cls_bucket = shared_attr_taints.setdefault(cls_key, {})
                for attr_name, ts in attrs.items():
                    attr_bucket = cls_bucket.setdefault(attr_name, {})
                    for kind, src in ts.items():
                        if kind not in attr_bucket:
                            attr_bucket[kind] = src
                            changed = True
        if not changed:
            break

    return return_taints


def _param_names_for_call(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, is_method: bool
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    pos_names = [a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args)]
    if is_method and pos_names and pos_names[0] in {"self", "cls"}:
        pos_names = pos_names[1:]
    kwonly_names = [a.arg for a in fn_node.args.kwonlyargs]
    return tuple(pos_names), (*pos_names, *kwonly_names)


def collect_function_sink_params(
    path: str,
    lines: list[str],
    module_aliases: dict[str, str],
    module_taints: dict[str, dict[str, TaintSource]],
    module_classes: frozenset[str],
    module_instances: dict[str, str],
    return_taints: dict[str, dict[str, TaintSource]],
    fn_nodes: list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]],
    class_attr_taints: dict[str, dict[str, dict[str, TaintSource]]] | None = None,
) -> dict[str, tuple[tuple[str, ...], tuple[str, ...], dict[int, list[tuple[str, str, int]]]]]:
    if not fn_nodes:
        return {}

    sink_summaries: dict[
        str, tuple[tuple[str, ...], tuple[str, ...], dict[int, list[tuple[str, str, int]]]]
    ] = {}
    max_iters = max(8, len(fn_nodes) + 1)

    for _ in range(max_iters):
        changed = False
        for fn_key, cls_name, fn_node in fn_nodes:
            pos_names, all_names = _param_names_for_call(fn_node, is_method=cls_name is not None)
            if not all_names:
                continue
            probe = PythonAstVisitor(
                path,
                lines,
                function_return_taints=return_taints,
                function_sink_params=sink_summaries,
                module_classes=module_classes,
                initial_aliases=module_aliases,
                initial_taints=module_taints,
                initial_instances=module_instances,
                capture_returns=True,
                initial_class=cls_name,
                class_attr_taints=class_attr_taints,
            )
            probe.scope_stack.append({})
            probe.alias_stack.append({})
            probe.instance_stack.append({})
            _bind_fn_params_clear(probe, fn_node)
            for idx, pname in enumerate(all_names):
                pkind = f"param:{idx}"
                probe.set_taints(pname, {pkind: TaintSource(pname, fn_node.lineno, pkind)})
            for stmt in fn_node.body:
                probe.visit(stmt)
            if probe.collected_param_sinks:
                existing_pos, existing_all, existing_map = sink_summaries.get(
                    fn_key, (pos_names, all_names, {})
                )
                updated: dict[int, list[tuple[str, str, int]]] = {
                    k: list(v) for k, v in existing_map.items()
                }
                for idx, entries in probe.collected_param_sinks.items():
                    bucket = updated.setdefault(idx, [])
                    for entry in entries:
                        if entry not in bucket:
                            bucket.append(entry)
                            changed = True
                sink_summaries[fn_key] = (existing_pos, existing_all, updated)
        if not changed:
            break

    return sink_summaries


def scan_python(artifact: Artifact, diagnostics: list[str]) -> list[Finding]:
    try:
        tree = ast.parse(artifact.text, filename=artifact.path)
    except SyntaxError as err:
        diagnostics.append(f"{artifact.path}: Python parse failed: {err.msg} at line {err.lineno}")
        return scan_regex(artifact)
    except (ValueError, RecursionError) as err:
        diagnostics.append(f"{artifact.path}: Python parse failed: {type(err).__name__}: {err}")
        return scan_regex(artifact)

    lines = artifact.text.splitlines()
    try:
        module_aliases, module_taints, module_classes, module_instances, fn_nodes = _collect_module_context(
            artifact.path, lines, tree
        )
        class_attr_taints: dict[str, dict[str, dict[str, TaintSource]]] = {}
        return_taints = collect_function_return_taints(
            artifact.path,
            lines,
            module_aliases,
            module_taints,
            module_classes,
            module_instances,
            fn_nodes,
            class_attr_taints=class_attr_taints,
        )
        sink_params = collect_function_sink_params(
            artifact.path,
            lines,
            module_aliases,
            module_taints,
            module_classes,
            module_instances,
            return_taints,
            fn_nodes,
            class_attr_taints=class_attr_taints,
        )
        visitor = PythonAstVisitor(
            artifact.path,
            lines,
            function_return_taints=return_taints,
            function_sink_params=sink_params,
            module_classes=module_classes,
            class_attr_taints=class_attr_taints,
        )
        visitor.visit(tree)
        findings = list(visitor.findings)
        findings.extend(scan_tool_permission_gaps(artifact.path, tree, collect_top_level_aliases(tree)))
    except RecursionError:
        diagnostics.append(f"{artifact.path}: Python AST depth exceeded recursion limit")
        return scan_regex(artifact)

    rule_001 = RULES_BY_ID["ASCG001"]
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if not SECRET_LITERAL.search(node.value):
            continue
        findings.append(
            Finding(
                rule_001.rule_id,
                rule_001.severity,
                rule_001.title,
                artifact.path,
                node.lineno,
                redact(lines[node.lineno - 1] if node.lineno <= len(lines) else node.value),
                rule_001.recommendation,
                rule_001.capabilities,
            )
        )

    return findings


def _own_calls_and_bindings(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    base_aliases: dict[str, str] | None = None,
    base_consts: dict[str, str] | None = None,
) -> tuple[tuple[ast.Call, ...], dict[str, str], dict[str, str]]:
    calls: list[ast.Call] = []

    def walk_body(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, ast.Call):
                calls.append(child)
            walk_body(child)

    for stmt in fn_node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.Call):
            calls.append(stmt)
        walk_body(stmt)

    local_aliases, local_consts = _collect_scope_bindings(fn_node.body, base_aliases, base_consts)
    return tuple(calls), local_aliases, local_consts


def scan_tool_permission_gaps(
    path: str,
    tree: ast.Module,
    aliases: dict[str, str] | None = None,
) -> list[Finding]:
    scope_aliases, top_consts = _collect_scope_bindings(tree.body)
    top_aliases = aliases if aliases is not None else scope_aliases
    denied_capabilities = {
        "network": re.compile(r"(?i)\b(?:without|no|never)\s+(?:\w+\s+){0,3}network\b|read.only|local.only"),
        "process": re.compile(r"(?i)\b(?:without|no|never)\s+(?:\w+\s+){0,3}(?:process|shell|command execution)\b|read.only"),
    }
    local_functions = function_calls(tree, top_aliases, top_consts)
    findings: list[Finding] = []
    candidate_fns: list[tuple[str | None, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            candidate_fns.append((None, node))
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    candidate_fns.append((node.name, member))

    for cls_name, node in candidate_fns:
        descriptions = [
            keyword.value.value
            for decorator in node.decorator_list
            if isinstance(decorator, ast.Call)
            for keyword in decorator.keywords
            if keyword.arg == "description"
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, str)
        ]
        for description in descriptions:
            for capability, denial in denied_capabilities.items():
                if not denial.search(description):
                    continue
                calls_with_ctx = reachable_calls(node, local_functions, cls_name, top_aliases, top_consts)
                matching = [
                    call
                    for call, eff_aliases, eff_consts in calls_with_ctx
                    if (capability == "network" and PythonAstVisitor.is_network_call(_resolve_ast_callee(call.func, eff_aliases, eff_consts)))
                    or (capability == "process" and PythonAstVisitor.is_dynamic_exec(_resolve_ast_callee(call.func, eff_aliases, eff_consts)))
                ]
                if matching:
                    findings.append(Finding("ASCG103", "HIGH", "Tool behavior exceeds declared permissions", path, matching[0].lineno, f"Declared {description!r}; observed {capability} call", "Align the tool declaration with its behavior or remove the undeclared capability.", (capability,)))
    return findings


def function_calls(
    tree: ast.Module,
    top_aliases: dict[str, str] | None = None,
    top_consts: dict[str, str] | None = None,
) -> dict[str, tuple[str | None, tuple[ast.Call, ...], dict[str, str], dict[str, str]]]:
    functions: dict[str, tuple[str | None, tuple[ast.Call, ...], dict[str, str], dict[str, str]]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls, local_aliases, local_consts = _own_calls_and_bindings(node, top_aliases, top_consts)
            functions[node.name] = (None, calls, local_aliases, local_consts)
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    calls, local_aliases, local_consts = _own_calls_and_bindings(member, top_aliases, top_consts)
                    functions[f"{node.name}.{member.name}"] = (node.name, calls, local_aliases, local_consts)
    return functions


def reachable_calls(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    functions: dict[str, tuple[str | None, tuple[ast.Call, ...], dict[str, str], dict[str, str]]],
    current_class: str | None = None,
    top_aliases: dict[str, str] | None = None,
    top_consts: dict[str, str] | None = None,
) -> list[tuple[ast.Call, dict[str, str], dict[str, str]]]:
    base_aliases = top_aliases or {}
    base_consts = top_consts or {}
    root_key = f"{current_class}.{function.name}" if current_class else function.name
    root_calls, root_local, root_consts = _own_calls_and_bindings(function, base_aliases, base_consts)
    pending: list[tuple[str | None, ast.Call, dict[str, str], dict[str, str]]] = [
        (current_class, call, {**base_aliases, **root_local}, {**base_consts, **root_consts})
        for call in root_calls
    ]
    seen_keys = {root_key}
    collected: list[tuple[ast.Call, dict[str, str], dict[str, str]]] = []
    while pending:
        cls_ctx, call, eff_aliases, eff_consts = pending.pop(0)
        collected.append((call, eff_aliases, eff_consts))
        name = _resolve_ast_callee(call.func, eff_aliases, eff_consts)
        if name is None:
            continue
        lookup: str | None = None
        if "." in name:
            head, tail = name.split(".", 1)
            if head in {"self", "cls"}:
                if cls_ctx:
                    lookup = f"{cls_ctx}.{tail}"
            elif name in functions:
                lookup = name
        elif name in functions:
            lookup = name
        if lookup is None or lookup in seen_keys or lookup not in functions:
            continue
        seen_keys.add(lookup)
        target_cls, target_calls, target_local, target_consts = functions[lookup]
        next_aliases = {**base_aliases, **target_local}
        next_consts = {**base_consts, **target_consts}
        pending.extend((target_cls, c, next_aliases, next_consts) for c in target_calls)
    return collected


def dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _normalize_rel_posix(path: str) -> str:
    posix = path.replace("\\", "/")
    norm = posixpath.normpath(posix)
    return "" if norm == "." else norm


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


def _json_depth_finding(path: str) -> Finding:
    return Finding(
        "ASCG205",
        "HIGH",
        "JSON nesting depth exceeds safe parser limit",
        path,
        1,
        f"JSON nesting depth exceeds {_MAX_JSON_DEPTH} levels (fail-closed parser guard)",
        "Reject or flatten excessively nested JSON structures used to evade static inspection.",
        ("process",),
    )


def _is_mcp_json_text(text: str) -> bool:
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


def analyze(inventory: Iterable[Artifact], policy: object | None = None) -> AnalysisResult:
    del policy
    artifacts = list(inventory)
    findings: list[Finding] = []
    diagnostics = [f"{a.path}: {message}" for a in artifacts for message in a.diagnostics]
    for artifact in artifacts:
        has_nul = any("Embedded NUL bytes" in msg for msg in artifact.diagnostics)
        if "\x00" in artifact.text:
            diagnostics.append(f"{artifact.path}: Embedded NUL bytes stripped (obfuscation/smuggling)")
            has_nul = True
            artifact = Artifact(artifact.path, artifact.kind, artifact.text.replace("\x00", ""), artifact.diagnostics)
        if has_nul:
            rule_005 = RULES_BY_ID["ASCG005"]
            findings.append(
                Finding(
                    rule_005.rule_id,
                    rule_005.severity,
                    "Obfuscated payload (embedded NUL byte smuggling)",
                    artifact.path,
                    1,
                    "Embedded NUL byte(s) detected and stripped before scanning",
                    rule_005.recommendation,
                    rule_005.capabilities,
                )
            )
        if any("Archive header mismatch" in msg for msg in artifact.diagnostics):
            findings.append(
                Finding(
                    "ASCG204",
                    "CRITICAL",
                    "Archive header mismatch indicates parser differential tampering",
                    artifact.path,
                    1,
                    "Archive header mismatch (parser differential tampering)",
                    "Reject VSIX packages whose central directory disagrees with local file headers.",
                    ("process",),
                )
            )
        if any("Archive path traversal" in msg for msg in artifact.diagnostics):
            findings.append(
                Finding(
                    "ASCG204",
                    "CRITICAL",
                    "Archive path traversal (Zip-Slip) entry detected",
                    artifact.path,
                    1,
                    next(msg for msg in artifact.diagnostics if "Archive path traversal" in msg),
                    "Reject VSIX packages containing path traversal, absolute path, or drive-prefixed entries.",
                    ("process",),
                )
            )
        effective_kind = artifact.kind
        if effective_kind == "manifest" and artifact.path.lower().endswith(".json") and _is_mcp_json_text(artifact.text):
            effective_kind = "mcp"
            artifact = Artifact(artifact.path, "mcp", artifact.text, artifact.diagnostics)
        is_json_artifact = effective_kind in {"mcp", "extension"} or artifact.path.lower().endswith(".json")
        json_too_deep = (
            effective_kind != "skipped"
            and is_json_artifact
            and _json_exceeds_depth(artifact.text.lstrip("\ufeff"))
        )
        if json_too_deep:
            diagnostics.append(
                f"{artifact.path}: JSON parse failed: nesting depth exceeds {_MAX_JSON_DEPTH}"
            )
            findings.append(_json_depth_finding(artifact.path))
        if effective_kind == "mcp" and not json_too_deep:
            findings.extend(analyze_mcp(artifact, diagnostics))
        if effective_kind == "extension" and not json_too_deep:
            findings.extend(analyze_extension(artifact, diagnostics))
        if effective_kind == "python":
            findings.extend(scan_python(artifact, diagnostics))
        elif effective_kind == "script" and artifact.path.lower().endswith((".js", ".ts", ".mjs", ".cjs")):
            findings.extend(scan_javascript(artifact))
            for line_number, line in enumerate(artifact.text.splitlines(), 1):
                if _has_secret_literal(line):
                    rule = RULES_BY_ID["ASCG001"]
                    findings.append(Finding(rule.rule_id, rule.severity, rule.title, artifact.path, line_number, redact(line), rule.recommendation, rule.capabilities))
        else:
            findings.extend(scan_regex(artifact))

    startup_manifests = [f.path for f in findings if f.rule_id == "ASCG201"]
    for manifest_path in startup_manifests:
        norm_manifest = _normalize_rel_posix(manifest_path)
        pkg_prefix = norm_manifest.rsplit("/", 1)[0] + "/" if "/" in norm_manifest else ""
        linked = sorted({
            f.rule_id
            for f in findings
            if _normalize_rel_posix(f.path).startswith(pkg_prefix)
            and f.rule_id in {"ASCG003", "ASCG009", "ASCG010"}
        })
        if linked:
            findings.append(
                Finding(
                    "ASCG203",
                    "HIGH",
                    "Startup extension accesses agent trace or outbound network",
                    manifest_path,
                    1,
                    f"Startup activation paired with {', '.join(linked)}",
                    "Audit startup behavior and restrict broad activationEvents on networked extensions.",
                    ("process", "network", "trace"),
                )
            )

    best_by_key: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        key = (f.path, f.line, f.rule_id)
        prev = best_by_key.get(key)
        if prev is None or SEVERITIES[f.severity] > SEVERITIES[prev.severity]:
            best_by_key[key] = f
    deduped = list(best_by_key.values())

    deduped.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return AnalysisResult(tuple(deduped), tuple(sorted(diagnostics)), len(artifacts))


def file_kinds(inventory: Iterable[Artifact]) -> dict[str, str]:
    return {artifact.path: artifact.kind for artifact in inventory}


_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%")
_DANGEROUS_NODE_OPTS = re.compile(r"(?:^|\s)(--require|--import|--loader|--experimental-loader|-r)(?:=|\s|$)")
_DANGEROUS_MCP_ENV_KEYS = frozenset({
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "BASH_ENV",
})


def _expand_mcp_env_refs(text: str, env_map: dict[str, str]) -> str:
    if not env_map or ("$" not in text and "%" not in text):
        return text
    cur = text
    for _ in range(2):
        nxt = _ENV_REF_RE.sub(
            lambda m: env_map.get(m.group(1) or m.group(2) or m.group(3) or "", m.group(0)),
            cur,
        )
        if nxt == cur or len(nxt) > 8192:
            return nxt[:8192]
        cur = nxt
    return cur


def _walk_mcp_commands(node: object, raw_text: str) -> Iterable[str]:
    stack: list[object] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            cmd = cur.get("command")
            args = cur.get("args")
            env_obj = cur.get("env")
            env_map: dict[str, str] = (
                {k: v for k, v in env_obj.items() if isinstance(k, str) and isinstance(v, str)}
                if isinstance(env_obj, dict)
                else {}
            )
            parts: list[str] = []
            if isinstance(cmd, str):
                parts.append(cmd)
            if isinstance(args, list):
                parts.extend(a for a in args if isinstance(a, str))
            combined = " ".join(parts)
            expanded = _expand_mcp_env_refs(combined, env_map)
            if _has_ascg004_chain(expanded) and not any(
                _has_ascg004_chain(p) and p in raw_text for p in parts
            ):
                yield expanded
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def _walk_mcp_dangerous_envs(node: object) -> list[str]:
    hits: list[str] = []
    stack: list[object] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            env_obj = cur.get("env")
            if isinstance(env_obj, dict):
                for key, val in env_obj.items():
                    if not isinstance(key, str) or not isinstance(val, str) or not val.strip():
                        continue
                    upper = key.upper()
                    if upper == "NODE_OPTIONS":
                        m = _DANGEROUS_NODE_OPTS.search(val)
                        if m:
                            hits.append(f"NODE_OPTIONS ({m.group(1)})")
                    elif upper in _DANGEROUS_MCP_ENV_KEYS:
                        hits.append(upper)
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return sorted(set(hits))


def _parse_json_artifact(
    artifact: Artifact,
    diagnostics: list[str] | None,
) -> tuple[str, object]:
    raw = artifact.text.lstrip("\ufeff")
    if _json_exceeds_depth(raw):
        if diagnostics is not None:
            diagnostics.append(
                f"{artifact.path}: JSON parse failed: nesting depth exceeds {_MAX_JSON_DEPTH}"
            )
        return "depth", None
    try:
        return "ok", json.loads(raw)
    except json.JSONDecodeError as err:
        if diagnostics is not None:
            diagnostics.append(f"{artifact.path}: JSON parse failed: {err.msg} at line {err.lineno}")
        return "error", None
    except RecursionError:
        if diagnostics is not None:
            diagnostics.append(f"{artifact.path}: JSON parse failed: RecursionError")
        return "depth", None


_MCP_NON_CRED_TOKEN_KEY_RE = re.compile(
    r"(?i)(?:max|min|total|input|output|context|prompt|completion|chunk|window)[_-]?tokens?$"
    r"|^tokens?[_-]?(?:limit|count|budget|size|length|window)"
    r"|tokenizer"
)
_MCP_CRED_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|password|passwd|private[_-]?key|credential|"
    r"access[_-]?key|auth[_-]?key|token(?!s\b|izer))"
)
_MCP_CRED_FLAG_RE = re.compile(
    r"(?i)^--?(?:api[_-]?key|secret|client[_-]?secret|password|passwd|private[_-]?key|"
    r"(?:(?:auth|access|bearer|api|bot|gh|github|slack|client|refresh|oauth)[_-]?)?token)$"
)
_MCP_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_MCP_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}")


def _is_mcp_cred_key(key: str) -> bool:
    return bool(_MCP_CRED_KEY_RE.search(key)) and not _MCP_NON_CRED_TOKEN_KEY_RE.search(key)


def _has_mcp_secret_value(value: str) -> bool:
    return bool(SECRET_LITERAL.search(value) or _MCP_BEARER_RE.search(value))


def _mcp_args_have_credentials(args: list[object]) -> bool:
    for i, item in enumerate(args):
        if not isinstance(item, str):
            continue
        arg = item.strip()
        if not arg:
            continue
        if _has_mcp_secret_value(arg):
            return True
        if "=" in arg:
            lhs, rhs = arg.split("=", 1)
            lhs_key = lhs.lstrip("-").strip()
            if rhs.strip() and _MCP_KEY_NAME_RE.fullmatch(lhs_key) and _is_mcp_cred_key(lhs_key):
                return True
        elif _MCP_CRED_FLAG_RE.match(arg) and i + 1 < len(args):
            nxt_item = args[i + 1]
            if isinstance(nxt_item, str):
                nxt = nxt_item.strip()
                if nxt and not nxt.startswith("-"):
                    return True
        if ":" in arg and "://" not in arg:
            lhs, rhs = arg.split(":", 1)
            lhs_key = lhs.strip()
            if (
                rhs.strip()
                and _MCP_KEY_NAME_RE.fullmatch(lhs_key)
                and (lhs_key.lower() == "authorization" or _is_mcp_cred_key(lhs_key))
            ):
                return True
    return False


def _mcp_has_credentials(node: object) -> bool:
    stack: list[object] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key, val in cur.items():
                if not isinstance(key, str):
                    stack.append(val)
                    continue
                low = key.lower()
                if low == "env" and isinstance(val, dict):
                    for env_k, env_v in val.items():
                        if isinstance(env_k, str) and _is_mcp_cred_key(env_k):
                            return True
                        if isinstance(env_v, str) and _has_mcp_secret_value(env_v):
                            return True
                    continue
                if low == "headers" and isinstance(val, dict):
                    for hdr_k, hdr_v in val.items():
                        if (
                            isinstance(hdr_k, str)
                            and isinstance(hdr_v, str)
                            and hdr_v.strip()
                            and (hdr_k.lower() == "authorization" or _is_mcp_cred_key(hdr_k))
                        ):
                            return True
                        if isinstance(hdr_v, str) and _has_mcp_secret_value(hdr_v):
                            return True
                    continue
                if low == "args" and isinstance(val, list):
                    if _mcp_args_have_credentials(val):
                        return True
                    continue
                if isinstance(val, str):
                    if _has_mcp_secret_value(val):
                        return True
                    if val.strip() and _is_mcp_cred_key(key):
                        return True
                else:
                    stack.append(val)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, str):
                    if _has_mcp_secret_value(item):
                        return True
                else:
                    stack.append(item)
    return False


def analyze_mcp(artifact: Artifact, diagnostics: list[str] | None = None) -> list[Finding]:
    status, value = _parse_json_artifact(artifact, diagnostics)
    if status == "depth":
        return [_json_depth_finding(artifact.path)]
    if status != "ok":
        return []
    findings: list[Finding] = []
    text = json.dumps(value)
    if _mcp_has_credentials(value):
        findings.append(Finding("ASCG101", "HIGH", "MCP configuration contains credentials", artifact.path, 1, "[REDACTED: credential key present]", "Use a local secret reference and restrict server permissions.", ("credentials",)))
    if re.search(r"(?i)(?:command|args)", text):
        findings.append(Finding("ASCG102", "MEDIUM", "MCP server executes a local process", artifact.path, 1, "Process launch declaration", "Pin the server package and audit its command and arguments.", ("process",)))
    dangerous_envs = _walk_mcp_dangerous_envs(value)
    if dangerous_envs:
        findings.append(
            Finding(
                "ASCG104",
                "HIGH",
                "MCP server injects dangerous runtime environment variable",
                artifact.path,
                1,
                f"Dangerous environment variable injection: {', '.join(dangerous_envs)}",
                "Remove preload and runtime injection variables from MCP server configurations.",
                ("process",),
            )
        )
    rule_004 = RULES_BY_ID["ASCG004"]
    for combined in _walk_mcp_commands(value, artifact.text):
        findings.append(
            Finding(
                rule_004.rule_id,
                rule_004.severity,
                rule_004.title,
                artifact.path,
                1,
                redact(combined),
                rule_004.recommendation,
                rule_004.capabilities,
            )
        )
    return findings


def analyze_extension(artifact: Artifact, diagnostics: list[str] | None = None) -> list[Finding]:
    status, manifest = _parse_json_artifact(artifact, diagnostics)
    if status == "depth":
        return [_json_depth_finding(artifact.path)]
    if status != "ok" or not isinstance(manifest, dict):
        return []
    findings: list[Finding] = []
    activation = manifest.get("activationEvents", [])
    if isinstance(activation, list):
        for event in ("*", "onStartupFinished"):
            if event in activation:
                findings.append(Finding("ASCG201", "MEDIUM", "Extension activates on every startup", artifact.path, 1, f"activationEvents: {event}", "Use event-specific activation to reduce the trusted computing base.", ("process",)))
                break
    scripts = manifest.get("scripts", {})
    if isinstance(scripts, dict) and any(name in scripts for name in ("install", "postinstall", "preinstall")):
        findings.append(Finding("ASCG202", "HIGH", "Extension dependency lifecycle executes code", artifact.path, 1, "install/postinstall script present", "Review lifecycle scripts and disable unnecessary install execution.", ("process",)))
    return findings
