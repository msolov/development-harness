"""Offline compatibility evidence for an operator-selected Codex executable."""
import hashlib
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from .contracts import SCHEMAS, Blocked, encode
from .records import durable_write, load
from .workspace import digest

DEFAULT_CACHE = Path.home() / ".cache" / "development-harness" / "codex"
VERSION = re.compile(rb"codex-cli ((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\."
                     rb"(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)")
HEX = re.compile(r"[0-9a-f]{64}")
CONTRACTS = ("implementation", "audit")
CHECKS = {
    "approval_interface", "implementation_exec", "audit_exec", "sandbox_interface",
    "effective_tool_policy", "local_auth_interface", "structured_output_contracts",
}
EXEC_FLAGS = ("--config", "--disable", "--strict-config", "--ephemeral",
              "--skip-git-repo-check", "--model", "--json", "--color", "--output-schema",
              "--output-last-message")
SANDBOX_FLAGS = ("--config", "--disable", "--include-managed-config", "--permission-profile")


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def fingerprint(binary):
    try:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise Blocked("Select an existing trusted Codex executable")
        with binary.open("rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise Blocked("Select a regular Codex executable")
            checksum = hashlib.sha256()
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                checksum.update(chunk)
            if _stamp(before) != _stamp(os.fstat(handle.fileno())):
                raise Blocked("Codex executable changed while fingerprinting")
        if _stamp(before) != _stamp(binary.stat()):
            raise Blocked("Codex executable changed while fingerprinting")
    except OSError as exc:
        raise Blocked("Cannot read the selected Codex executable") from exc
    return checksum.hexdigest(), _stamp(before)


def require_same(binary, expected):
    if fingerprint(binary) != expected:
        raise Blocked("Codex executable changed during preflight or execution. Start a new preflight.")


def checked_policy(adapter):
    # Changes to the launcher, validator, probe logic or schemas invalidate prior evidence.
    supporting_files = ("adapters.py", "contracts.py", "platform_paths.py", "qualification.py", "skills.py")
    return digest(encode({
        "platform": [sys.platform, os.uname().machine],
        "launcher": {name: digest(Path(__file__).with_name(name).read_bytes())
                     for name in supporting_files},
        "executable_paths": adapter.executable_path_policy(),
        "schemas": {name: digest((SCHEMAS / (name + ".json")).read_bytes()) for name in CONTRACTS},
        "argv": [adapter.exec_command(name, Path("message.json"), model="harness-model")
                 for name in CONTRACTS],
    }))


def advertised(output, flags):
    return all(re.search(rb"^[ \t]*(?:-[A-Za-z],[ \t]*)?" + flag.encode() +
                         rb"(?=[ \t,=<\r\n]|$)", output, re.MULTILINE) for flag in flags)


def _schema_checks():
    """Verify both local contracts use the closed JSON Schema subset we validate."""
    def check(node, definitions):
        if type(node) is not dict:
            raise Blocked("Invalid structured-output schema")
        if "$ref" in node:
            reference = node["$ref"]
            prefix = "#/$defs/"
            if (set(node) != {"$ref"} or not isinstance(reference, str)
                    or not reference.startswith(prefix) or reference[len(prefix):] not in definitions):
                raise Blocked("Unsupported structured-output schema reference")
            return
        if node.get("type") == "object":
            props = node.get("properties")
            fields = node.get("required")
            if (type(props) is not dict or type(fields) is not list
                    or not all(isinstance(field, str) for field in fields)
                    or len(fields) != len(props) or set(fields) != props.keys()
                    or node.get("additionalProperties") is not False):
                raise Blocked("Structured-output schemas must declare closed, required fields")
            for field in props.values():
                check(field, definitions)
        elif node.get("type") == "array":
            check(node.get("items"), definitions)
        elif node.get("type") not in ("string", "boolean"):
            raise Blocked("Unsupported structured-output schema type")

    observed = {}
    for name in CONTRACTS:
        path = SCHEMAS / (name + ".json")
        schema = load(path)
        if type(schema) is not dict or schema.get("type") != "object":
            raise Blocked("Structured-output schema must be an object")
        definitions = schema.get("$defs", {})
        if type(definitions) is not dict:
            raise Blocked("Invalid structured-output schema definitions")
        check(schema, definitions)
        for definition in definitions.values():
            check(definition, definitions)
        observed[name] = digest(path.read_bytes())
    return digest(encode(observed))


def _matching_record(path, identity, policy):
    try:
        record = load(path)
    except (FileNotFoundError, Blocked):
        return None
    if (type(record) is dict and record.get("format") == 1 and record.get("scope") == "offline"
            and record.get("binary") == identity and record.get("policy_sha256") == policy
            and record.get("decision") == "QUALIFIED" and record.get("reason") is None
            and isinstance(record.get("checked_at"), str)):
        checks = record.get("checks")
        if (type(checks) is dict and checks.keys() == CHECKS
                and all(isinstance(value, str) and HEX.fullmatch(value) for value in checks.values())):
            return record
    return None


def qualify(adapter, cache):
    binary = adapter.binary
    binary_fingerprint = fingerprint(binary)
    policy = checked_policy(adapter)
    with TemporaryDirectory(prefix="harness-codex-qualification-") as scratch:
        directory = Path(scratch).resolve()
        version = adapter.offline_output(directory, [str(binary), "--version"], "version").strip()
        label = VERSION.fullmatch(version)
        if not label or len(version) > 100:
            raise Blocked("Codex did not report a recognized CLI version")
        identity = {"path": str(binary), "version": label[1].decode("ascii"),
                    "sha256": binary_fingerprint[0]}
        key = digest(encode({"binary": identity, "policy_sha256": policy}))
        path = cache / (key + ".json")
        record = _matching_record(path, identity, policy)
        if record is None:
            checks = {}
            reason = None
            try:
                adapter.offline_checks(directory, checks)
                checks["structured_output_contracts"] = _schema_checks()
            except Blocked as exc:
                reason = str(exc)
            if reason is None and checks.keys() != CHECKS:
                raise Blocked("Compatibility qualification is incomplete")
            record = {"format": 1, "scope": "offline", "binary": identity, "policy_sha256": policy,
                      "checked_at": datetime.now(timezone.utc).isoformat(),
                      "decision": "BLOCKED" if reason else "QUALIFIED",
                      "reason": reason, "checks": checks}
            require_same(binary, binary_fingerprint)
            cache.mkdir(mode=0o700, exist_ok=True, parents=True)
            durable_write(path, encode(record))
        else:
            require_same(binary, binary_fingerprint)
        return record, path, binary_fingerprint
