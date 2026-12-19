import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness.contracts import Blocked, encode
from harness.platform_paths import SANDBOX_EXEC, system_path
from harness.records import load
from harness.run import Journal, run
from harness.verification import OUTCOMES, PROVENANCE, RUNNER, Verification
from harness.workspace import digest, git

NATIVE_TESTS = sys.platform == "darwin" and os.environ.get("HARNESS_NATIVE_TESTS") == "1"


def summary(status, *, tests_run=1, failed_tests=(), **outcomes):
    return {"status": status, "tests_run": tests_run, "failed_tests": list(failed_tests),
            "outcomes": {**dict.fromkeys(OUTCOMES, 0), **outcomes}}


class ReviewFixture:
    name = "test-fixture"

    def __init__(self, *, false_pass=False):
        self.false_pass = false_pass
        self.requests = []

    def invoke(self, role, request, context):
        self.requests.append((role, request))
        if role == "engineer":
            text = "good\n" if request.get("previous_executable_check") else "bad\n"
            return encode({
                "status": "IMPLEMENTED", "summary": "Supply test edits.", "approval_requests": [],
                "changes": [{"op": "write", "path": "app.txt", "contents": text},
                            {"op": "write", "path": "added.txt", "contents": "new"},
                            *([{"op": "delete", "path": "removed.txt", "contents": ""}]
                              if request["attempt"] == 1 else [])],
            })
        test = request["evidence"]["executable_check"]
        reject = test is not None and test["status"] == "TEST_FAILED" and not self.false_pass
        return encode({
            "verdict": "REJECT" if reject else "PASS", "summary": "Review the measured test.",
            "revision": request["revision"], "evidence_sha256": request["evidence_sha256"],
            "reviewed_criteria": ["added"],
            "findings": [{"id": "regression", "criterion_id": "added", "evidence": "Bad value.",
                          "requested_change": "Use the good value.", "requires_approval": False}]
                        if reject else [],
        })


class VerificationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.runs = self.root / "run"
        self.runs.mkdir()
        for name, contents in (("app.txt", "original\n"), ("removed.txt", ""),
                               ("untouched.txt", "committed dependency\n"),
                               ("executable.md", "# Existing executable file\n"),
                               ("cli_checks.py", """\
import unittest
from pathlib import Path

class Checks(unittest.TestCase):
    def test_contents(self):
        self.assertEqual(Path("app.txt").read_text(), "good\\n")
"""),
                               ("checks.py", self.fixture_module())):
            (self.repo / name).write_text(contents)
        (self.repo / "executable.md").chmod(0o755)
        git(self.repo, "init", "-b", "fixture")
        git(self.repo, "add", "--", ".")
        git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-m", "Offline fixture")
        self.revision = git(self.repo, "rev-parse", "HEAD").decode().strip()
        (self.repo / "untouched.txt").write_text("original working tree sentinel\n")
        self.task = {
            "version": 1, "id": "test-verification", "objective": "Verify the offline fixture.",
            "authority": "routine", "source_files": ["app.txt", "removed.txt"],
            "editable_paths": ["app.txt", "removed.txt", "added.txt"],
            "acceptance_criteria": [{
                "id": "added", "description": "Add the requested contents.",
                "check": {"kind": "file_equals", "path": "added.txt", "value": "new"},
            }],
        }
        self.adapter = ReviewFixture()
        self.verification = Verification("checks", 15)

    def fixture_module(self):
        return f"""\
import errno
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

class Checks(unittest.TestCase):
    def test_checkout_and_boundary(self):
        self.assertEqual(Path("untouched.txt").read_text(), "committed dependency\\n")
        self.assertFalse(Path("removed.txt").exists())
        self.assertEqual(Path("added.txt").read_text(), "new")
        self.assertFalse(Path(".git").exists())
        with self.assertRaises(PermissionError):
            Path("app.txt").write_text("mutation")
        with self.assertRaises(PermissionError):
            Path({str(self.repo / "untouched.txt")!r}).write_text("original mutation")
        with self.assertRaises(PermissionError):
            Path({str(self.repo / "untouched.txt")!r}).read_text()
        with tempfile.TemporaryDirectory() as scratch_dir:
            scratch = Path(scratch_dir)
            original = Path({str(self.repo / "untouched.txt")!r})
            symlink = scratch / "symlink"
            symlink.symlink_to(original)
            with self.assertRaises(PermissionError):
                symlink.write_text("symlink mutation")
            with self.assertRaises(PermissionError):
                (scratch / "hardlink").hardlink_to(original)
        with self.assertRaises(PermissionError):
            subprocess.run([{system_path("usr", "bin", "true")!r}], check=True)
        with socket.socket() as sock:
            with self.assertRaises(OSError) as blocked:
                sock.bind(("127.0.0.1", 0))
            self.assertIn(blocked.exception.errno, (errno.EPERM, errno.EACCES))
        with tempfile.TemporaryFile() as scratch:
            scratch.write(b"private")
        self.assertEqual(Path("app.txt").read_text(), "good\\n")
"""

    def launch(self, verification=None, calls=4):
        return run(Journal(self.runs), self.task, self.repo, self.revision, self.adapter, calls,
                   verification=verification)

    def sandbox_result(self, argv, *, cwd, **_kwargs):
        self.assertEqual(argv[0], SANDBOX_EXEC)
        self.assertEqual(argv[-1], "checks")
        self.assertEqual((cwd / "untouched.txt").read_text(), "committed dependency\n")
        self.assertFalse((cwd / ".git").exists())
        self.assertFalse((cwd / "removed.txt").exists())
        differs = (cwd / "app.txt").read_text() != "good\n"
        report = (summary("TEST_FAILED", failures=1,
                          failed_tests=["checks.Checks.test_checkout_and_boundary"])
                  if differs else summary("PASS", passed=1))
        return int(differs), encode(report), b"Test fixture diagnostics."

    def test_existing_editable_paths_cannot_be_treated_as_new_files(self):
        for path in ("app.txt", "APP.txt", "app.txt/nested", "removed.txt"):
            with self.subTest(path=path), tempfile.TemporaryDirectory(dir=self.root) as directory:
                task = {**self.task, "source_files": [], "editable_paths": [path, "added.txt"]}
                state = run(Journal(Path(directory)), task, self.repo, self.revision, self.adapter, 2)
                self.assertEqual(state["decision"], "BLOCKED")
                self.assertEqual(state["calls"], 0)
                self.assertRegex(state["reason"], "source projection|conflicts with the pinned Git tree")
        self.assertEqual(self.adapter.requests, [])

    def test_auditor_receives_exact_create_modify_delete_against_pinned_base(self):
        with patch("harness.verification.child", return_value=(0, encode(summary("PASS", passed=1)), b"")):
            state = self.launch(self.verification)
        self.assertEqual(state["decision"], "PASS")
        role, audit = self.adapter.requests[-1]
        self.assertEqual(role, "auditor")
        self.assertEqual(audit["base_commit"], self.revision)
        diff = audit["diff"]
        changes = {item["path"]: item for item in diff["changes"]}
        self.assertEqual({name: item["operation"] for name, item in changes.items()},
                         {"added.txt": "create", "app.txt": "modify", "removed.txt": "delete"})
        self.assertIsNone(changes["added.txt"]["before"])
        self.assertEqual(changes["added.txt"]["after"]["contents"], "new")
        self.assertEqual(changes["app.txt"]["before"]["contents"], "original\n")
        self.assertEqual(changes["app.txt"]["after"]["contents"], "bad\n")
        self.assertEqual(changes["removed.txt"]["before"]["contents"], "")
        self.assertIsNone(changes["removed.txt"]["after"])
        self.assertEqual(audit["evidence"]["diff_sha256"], digest(encode(diff)))
        self.assertEqual(load(self.runs / "round-1/diff.json"), diff)

    def test_code_task_cannot_omit_verification(self):
        task_path = self.root / "task.json"
        task_path.write_bytes(encode(self.task))
        result = subprocess.run(
            [sys.executable, "-B", "-m", "harness", "run", str(task_path),
             "--repo", str(self.repo), "--revision", self.revision, "--runs", str(self.runs)],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=10,
        )
        directory, = self.runs.glob("run-*")
        state = load(directory / "state.json")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 0))
        self.assertIn("requires executable verification", state["reason"])

    def test_executable_markdown_does_not_get_documentation_exemption(self):
        self.task.update(source_files=["executable.md"], editable_paths=["executable.md"])
        self.task["acceptance_criteria"][0]["check"]["path"] = "executable.md"
        state = self.launch()
        self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 0))
        self.assertIn("requires executable verification", state["reason"])

    def test_documentation_scope_cannot_add_code(self):
        self.task.update(source_files=[], editable_paths=["docs/guide.md"])
        for criterion in self.task["acceptance_criteria"]:
            criterion["check"]["path"] = "docs/guide.md"
        code_edit = encode({"status": "IMPLEMENTED", "summary": "Add Python.",
                            "approval_requests": [],
                            "changes": [{"op": "write", "path": "docs/helper.py", "contents": "pass"}]})
        with patch.object(self.adapter, "invoke", return_value=code_edit):
            state = self.launch()
        self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 1))
        self.assertIn("unauthorized", state["reason"])

    def test_documentation_task_can_pass_without_execution(self):
        path = "docs/guide.md"
        self.task.update(source_files=[], editable_paths=[path])
        self.task["acceptance_criteria"][0]["check"]["path"] = path
        invoke = self.adapter.invoke

        def documentation(role, request, context):
            if role == "engineer":
                return encode({"status": "IMPLEMENTED", "summary": "Write the guide.",
                               "approval_requests": [],
                               "changes": [{"op": "write", "path": path, "contents": "new"}]})
            return invoke(role, request, context)

        with patch.object(self.adapter, "invoke", side_effect=documentation), patch(
            "harness.run.execute"
        ) as execute:
            state = self.launch()
        self.assertEqual((state["decision"], state["calls"]), ("PASS", 2))
        self.assertEqual((self.runs / "round-1/workspace" / path).stat().st_mode & 0o111, 0)
        execute.assert_not_called()

    def test_failed_test_is_audited_and_returned_to_correction(self):
        with patch("harness.verification.child", side_effect=self.sandbox_result) as runner:
            state = self.launch(self.verification)
        self.assertEqual((state["decision"], state["calls"]), ("PASS", 4))
        self.assertEqual(runner.call_count, 2)
        first = load(self.runs / "round-1/evidence.json")["executable_check"]
        second = load(self.runs / "round-2/evidence.json")["executable_check"]
        self.assertEqual((first["status"], first["exit_status"]), ("TEST_FAILED", 1))
        self.assertEqual(self.adapter.requests[2][1]["previous_executable_check"], first)
        self.assertEqual((second["status"], second["exit_status"]), ("PASS", 0))
        self.assertEqual(second["provenance"], PROVENANCE)
        self.assertEqual(second["command"], first["command"])
        self.assertEqual(second["base_commit"], self.revision)
        self.assertNotEqual(first["candidate_revision"], second["candidate_revision"])
        self.assertEqual(first["output_sha256"], digest(
            (self.runs / "round-1/test-output.log").read_bytes()))
        self.assertEqual((self.repo / "untouched.txt").read_text(), "original working tree sentinel\n")
        self.assertEqual(git(self.repo, "rev-parse", "HEAD").decode().strip(), self.revision)

    def test_auditor_pass_cannot_override_a_failing_test(self):
        self.adapter.false_pass = True
        with patch("harness.verification.child", side_effect=self.sandbox_result):
            state = self.launch(self.verification)
        self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 2))
        self.assertIn("passing executable verification", state["reason"])

    def test_infrastructure_failure_halts_before_audit(self):
        with patch("harness.verification.child", return_value=(71, b"", b"sandbox denied")):
            state = self.launch(self.verification)
        check = load(self.runs / "round-1/evidence.json")["executable_check"]
        self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 1))
        self.assertIn("infrastructure failed", state["reason"])
        self.assertEqual((check["status"], check["exit_status"]), ("INFRASTRUCTURE_FAILED", 71))

    def test_missing_or_stale_test_evidence_blocks(self):
        for kind in ("missing", "stale attempt", "wrong revision", "wrong command"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as directory:
                def receipt(path, _repo, _tree, _diff, binding, _timeout):
                    if kind == "missing":
                        return None
                    edits = {"stale attempt": {"attempt": 0}, "wrong revision": {"candidate_revision": "0"},
                             "wrong command": {"command": ["external-command"]}}
                    (path / "test-output.log").write_bytes(b"")
                    return {**binding, **edits[kind], **summary("PASS", passed=1), "exit_status": 0,
                            "provenance": PROVENANCE, "reason": None,
                            "output_sha256": digest(b""), "output_bytes": 0, "output_truncated": False}
                with patch("harness.run.execute", side_effect=receipt):
                    state = run(Journal(Path(directory)), self.task, self.repo, self.revision,
                                self.adapter, 4, verification=self.verification)
                self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 1))
                self.assertIn("executable verification evidence", state["reason"])

    def test_no_pass_and_unapproved_exclusions_block_even_with_success_exit(self):
        scenarios = {
            "expected failure only": (0, summary("PASS", expected_failures=1)),
            "zero tests": (0, summary("PASS", tests_run=0)),
            "mixed expected failure": (0, summary("PASS", tests_run=2, passed=1, expected_failures=1)),
            "mixed skip": (3, summary("INCOMPLETE", tests_run=2, passed=1, skipped=1)),
        }
        for name, (code, report) in scenarios.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.root) as directory:
                with patch("harness.verification.child", return_value=(code, encode(report), b"")):
                    state = run(Journal(Path(directory)), self.task, self.repo, self.revision,
                                self.adapter, 4, verification=self.verification)
                self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 1))

    def test_runner_reports_genuine_passes_and_all_unittest_outcomes(self):
        passed = "def test_pass(self): pass"
        expected = "@unittest.expectedFailure\n    def test_expected(self): self.fail('expected')"
        skipped = "@unittest.skip('excluded')\n    def test_skipped(self): pass"
        cases = {
            "passed": ([passed], 0, summary("PASS", passed=1)),
            "expected_only": ([expected], 3, summary("INCOMPLETE", expected_failures=1)),
            "expected_mixed": ([passed, expected], 3, summary("INCOMPLETE", tests_run=2,
                                                             passed=1, expected_failures=1)),
            "skipped_only": ([skipped], 3, summary("INCOMPLETE", skipped=1)),
            "skipped_mixed": ([passed, skipped], 3, summary("INCOMPLETE", tests_run=2,
                                                           passed=1, skipped=1)),
            "unexpected": (["@unittest.expectedFailure\n    def test_actual(self): pass"], 1,
                           summary("TEST_FAILED", unexpected_successes=1,
                                   failed_tests=["unexpected.Fixture.test_actual"])),
            "assertion": (["def test_actual(self): self.fail('regression')"], 1,
                          summary("TEST_FAILED", failures=1, failed_tests=["assertion.Fixture.test_actual"])),
            "error": (["def test_actual(self): raise RuntimeError('test error')"], 1,
                      summary("TEST_FAILED", errors=1, failed_tests=["error.Fixture.test_actual"])),
            "setup_error": (["@classmethod\n    def setUpClass(cls): raise RuntimeError('setup')", passed], 1,
                            summary("TEST_FAILED", tests_run=0, errors=1)),
            "empty": (["pass"], 3, summary("INCOMPLETE", tests_run=0)),
        }
        for name, (methods, code, report) in cases.items():
            with self.subTest(name=name):
                (self.root / f"{name}.py").write_text(
                    "import unittest\nclass Fixture(unittest.TestCase):\n    "
                    + "\n    ".join(methods) + "\n"
                )
                result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", RUNNER, name],
                                        cwd=self.root, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(json.loads(result.stdout), report)

    def test_tampered_diagnostics_during_audit_blocks(self):
        invoke = self.adapter.invoke
        def tamper(role, request, context):
            response = invoke(role, request, context)
            if role == "auditor":
                log = context.parent / "test-output.log"
                log.chmod(0o600)
                log.write_bytes(b"changed")
            return response
        with patch.object(self.adapter, "invoke", side_effect=tamper), patch(
            "harness.verification.child", side_effect=self.sandbox_result
        ):
            state = self.launch(self.verification)
        self.assertEqual((state["decision"], state["calls"]), ("BLOCKED", 2))
        self.assertIn("diagnostics mismatch", state["reason"])

    def test_operator_selector_rejects_command_arguments(self):
        for command in ("external-command", "checks;echo invalid", "-m", "checks --help", ""):
            with self.subTest(command=command), self.assertRaises(Blocked):
                Verification(command, 15)

    @unittest.skipUnless(NATIVE_TESTS,
                         "requires a native macOS sandbox outside a managed sandbox")
    def test_native_checkout_and_correction(self):
        state = self.launch(self.verification)
        self.assertEqual((state["decision"], state["calls"]), ("PASS", 4), state)
        first = load(self.runs / "round-1/evidence.json")["executable_check"]
        self.assertEqual(first["failed_tests"], ["checks.Checks.test_checkout_and_boundary"])
        self.assertEqual((self.repo / "app.txt").read_text(), "original\n")
        self.assertEqual((self.repo / "untouched.txt").read_text(), "original working tree sentinel\n")

    @unittest.skipUnless(NATIVE_TESTS,
                         "requires a native macOS sandbox outside a managed sandbox")
    def test_cli_selects_the_fixed_test_command(self):
        task_path = self.root / "task.json"
        task_path.write_bytes(encode({
            **self.task, "source_files": ["app.txt"], "editable_paths": ["app.txt"],
            "acceptance_criteria": [{
                "id": "greeting-text", "description": "Use the check's expected value.",
                "check": {"kind": "file_equals", "path": "app.txt", "value": "good\n"},
            }],
        }))
        result = subprocess.run(
            [sys.executable, "-B", "-m", "harness", "run", str(task_path),
             "--repo", str(self.repo), "--revision", self.revision, "--runs", str(self.runs),
             "--scenario", "correction", "--verify-unittest", "cli_checks", "--max-agent-calls", "4"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        directory, = self.runs.glob("run-*")
        receipts = [load(directory / f"round-{index}/evidence.json")["executable_check"]
                    for index in (1, 2)]
        self.assertEqual([item["exit_status"] for item in receipts], [1, 0])
        self.assertEqual({item["command"][-1] for item in receipts}, {"cli_checks"})


if __name__ == "__main__":
    unittest.main()
