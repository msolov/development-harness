"""Run an operator-selected unittest module against a disposable candidate checkout."""
import math
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from .adapters import child, clean_env
from .contracts import Blocked, decode
from .platform_paths import SANDBOX_EXEC, system_path
from .records import durable_write
from .workspace import digest, repository_roots, test_checkout

MODULE = re.compile(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*", re.ASCII)
LOG_LIMIT = 4096
EXIT_STATUS = {"PASS": 0, "TEST_FAILED": 1, "INFRASTRUCTURE_FAILED": 2, "INCOMPLETE": 3}
OUTCOMES = ("passed", "failures", "errors", "skipped", "expected_failures", "unexpected_successes")
PROVENANCE = "candidate_process"
RUNNER = """\
import contextlib
import importlib
import json
from pathlib import Path
import re
import sys
import unittest

class Result(unittest.TextTestResult):
    passed = 0

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed += 1

def check(name):
    with contextlib.redirect_stdout(sys.stderr):
        sys.path.insert(0, str(Path.cwd()))
        module = importlib.import_module(name)
        if not Path(module.__file__).resolve().is_relative_to(Path.cwd()):
            raise ValueError("Test module must come from the checkout")
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromModule(module)
        if loader.errors:
            raise ValueError("Could not load the selected test suite")
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=Result).run(suite)
    counts = {
        "passed": result.passed,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses),
    }
    unsuccessful = [test for test, _ in result.failures + result.errors]
    unsuccessful.extend(result.unexpectedSuccesses)
    failures = [
        test.id() for test in unsuccessful
        if re.fullmatch(r"[a-zA-Z0-9_.]{1,240}", test.id())
    ]
    if unsuccessful:
        status = "TEST_FAILED"
    elif not result.passed or result.skipped or result.expectedFailures or result.passed != result.testsRun:
        status = "INCOMPLETE"
    else:
        status = "PASS"
    return {"status": status, "tests_run": result.testsRun, "outcomes": counts,
            "failed_tests": failures[:32]}

try:
    report = check(sys.argv[1])
except Exception:
    import traceback
    traceback.print_exc()
    report = {"status": "INFRASTRUCTURE_FAILED", "tests_run": 0, "outcomes": dict.fromkeys(
        ("passed", "failures", "errors", "skipped", "expected_failures", "unexpected_successes"), 0),
        "failed_tests": []}
print(json.dumps(report))
sys.exit({"PASS": 0, "TEST_FAILED": 1, "INFRASTRUCTURE_FAILED": 2, "INCOMPLETE": 3}[report["status"]])
"""


@dataclass(frozen=True)
class Verification:
    module: str
    timeout: float

    def __post_init__(self):
        if len(self.module) > 200 or not MODULE.fullmatch(self.module):
            raise Blocked("Verification requires a dotted unittest module name")
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise Blocked("Verification timeout must be a finite positive number")

    def command(self):
        # Homebrew's framework launcher spawns a second executable. Invoke the
        # interpreter directly so the test process can run with fork denied.
        framework = Path(sys.base_prefix) / "Resources/Python.app/Contents/MacOS/Python"
        interpreter = (framework if framework.is_file() else Path(sys.executable)).resolve()
        return [str(interpreter), "-I", "-S", "-B", "-c", RUNNER, self.module]


def _sandbox_command(command, checkout, scratch, protected):
    if sys.platform != "darwin":
        raise Blocked("Executable verification requires the native macOS sandbox")
    parameters = {
        "PYTHON": command[0], "RUNTIME": str(Path(sys.base_prefix).resolve()),
        "CHECKOUT": str(checkout), "SCRATCH": str(scratch),
        "USERS": system_path("Users"), "VOLUMES": system_path("Volumes"),
        "SYSTEM_TMP": system_path("private", "tmp"),
        "SYSTEM_TEMP_FOLDERS": system_path("private", "var", "folders"),
        **{f"SOURCE{i}": str(path) for i, path in enumerate(protected)},
    }
    profile = """(version 1)
(allow default)
(deny network*)
(deny mach-lookup)
(deny mach-register)
(deny signal)
(deny process-fork)
(deny process-exec (require-not (literal (param "PYTHON"))))
(deny file-write* (require-not (subpath (param "SCRATCH"))))
(deny file-read-data
  (require-all
    (require-any (subpath (param "USERS")) (subpath (param "VOLUMES"))
      (subpath (param "SYSTEM_TMP")) (subpath (param "SYSTEM_TEMP_FOLDERS")))
    (require-not (subpath (param "CHECKOUT")))
    (require-not (subpath (param "SCRATCH")))
    (require-not (subpath (param "RUNTIME")))))"""
    profile += "".join(f'\n(deny file-read-data (subpath (param "SOURCE{i}")))'
                       for i in range(len(protected)))
    options = [part for key, value in parameters.items() for part in ("-D", f"{key}={value}")]
    return [SANDBOX_EXEC, *options, "-p", profile, *command]


def _valid_summary(summary, exit_status):
    if (type(exit_status) is not int
            or type(summary) is not dict
            or summary.keys() != {"status", "tests_run", "outcomes", "failed_tests"}
            or type(summary["status"]) is not str or summary["status"] not in EXIT_STATUS
            or EXIT_STATUS[summary["status"]] != exit_status
            or type(summary["tests_run"]) is not int or summary["tests_run"] < 0
            or type(summary["failed_tests"]) is not list or len(summary["failed_tests"]) > 32
            or any(type(item) is not str or len(item) > 240 or not MODULE.fullmatch(item)
                   for item in summary["failed_tests"])):
        return False
    counts = summary["outcomes"]
    if (type(counts) is not dict or counts.keys() != set(OUTCOMES)
            or any(type(count) is not int or count < 0 for count in counts.values())):
        return False
    tests_run = summary["tests_run"]
    if sum(counts[name] for name in ("passed", "expected_failures", "unexpected_successes")) > tests_run:
        return False
    failures = sum(counts[name] for name in ("failures", "errors", "unexpected_successes"))
    if failures:
        return summary["status"] == "TEST_FAILED"
    if summary["failed_tests"]:
        return False
    if summary["status"] == "INFRASTRUCTURE_FAILED":
        return tests_run == 0 and not any(counts.values())
    exclusions = counts["skipped"] + counts["expected_failures"]
    if counts["passed"] == tests_run and tests_run > 0 and not exclusions:
        return summary["status"] == "PASS"
    return summary["status"] == "INCOMPLETE"


def execute(directory, repo, tree, diff, binding, timeout):
    """Return a bound receipt and retain bounded diagnostics for the operator."""
    result = None
    output = b""
    reason = None
    exit_status = None
    try:
        with TemporaryDirectory(prefix="verification-", dir=directory) as name:
            work = Path(name).resolve()
            scratch, checkout = work / "scratch", work / "checkout"
            scratch.mkdir(mode=0o700)
            protected = repository_roots(repo)
            argv = _sandbox_command(binding["command"], checkout, scratch, protected)
            test_checkout(checkout, repo, tree, diff["changes"])
            env = {**clean_env(scratch), "TMPDIR": str(scratch)}
            exit_status, stdout, output = child(
                argv, env=env, cwd=checkout, timeout=timeout, allow_failure=True,
                stderr_limit=LOG_LIMIT + 1,
            )
            try:
                result = decode(stdout)
            except Blocked:
                result = None
            if not _valid_summary(result, exit_status):
                reason = "Unittest runner did not return a valid result"
                result = None
            elif result["status"] == "INFRASTRUCTURE_FAILED":
                reason = "Unittest suite could not complete its required checks"
            elif result["status"] == "INCOMPLETE":
                reason = "The required suite needs a genuine pass and excludes skips and expected failures"
    except Blocked as exc:
        result = None
        reason = str(exc)
    except (OSError, ValueError) as exc:
        result = None
        reason = f"Test checkout or execution failed ({type(exc).__name__})"
    diagnostics = output[:LOG_LIMIT]
    durable_write(directory / "test-output.log", diagnostics, sealed=True)
    if result is None:
        result = {"status": "INFRASTRUCTURE_FAILED", "tests_run": 0,
                  "outcomes": dict.fromkeys(OUTCOMES, 0), "failed_tests": []}
    return {**binding, **result, "provenance": PROVENANCE, "exit_status": exit_status, "reason": reason,
            "output_sha256": digest(diagnostics), "output_bytes": len(diagnostics),
            "output_truncated": len(output) > LOG_LIMIT}


def check_receipt(directory, receipt, binding):
    if binding is None:
        if receipt is not None:
            raise Blocked("Unexpected executable verification evidence")
        return
    if (type(receipt) is not dict or any(receipt.get(key) != value for key, value in binding.items())
            or receipt.get("provenance") != PROVENANCE
            or type(receipt.get("status")) is not str or receipt["status"] not in EXIT_STATUS):
        raise Blocked("Missing, stale or mismatched executable verification evidence")
    try:
        with (directory / "test-output.log").open("rb") as handle:
            diagnostics = handle.read(LOG_LIMIT + 1)
    except OSError as exc:
        raise Blocked("Executable verification diagnostics are missing") from exc
    if (len(diagnostics) > LOG_LIMIT or receipt.get("output_sha256") != digest(diagnostics)
            or receipt.get("output_bytes") != len(diagnostics)):
        raise Blocked("Executable verification diagnostics mismatch")
    if receipt["status"] != "INFRASTRUCTURE_FAILED":
        summary = {key: receipt.get(key) for key in ("status", "tests_run", "outcomes", "failed_tests")}
        if (not _valid_summary(summary, receipt.get("exit_status"))
                or (receipt.get("reason") is not None) != (receipt["status"] == "INCOMPLETE")):
            raise Blocked("Invalid executable verification result")
