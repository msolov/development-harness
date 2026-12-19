import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from harness.adapters import CodexAdapter
from harness.contracts import Blocked, decode, validate
from harness.platform_paths import GIT, SYSTEM_PATH

PROJECT = Path(__file__).resolve().parents[1]
TASK = PROJECT / "examples/greeting.json"
FIXTURE = Path("examples/greeting.txt")


def launch(*args, **options):
    return subprocess.run(
        [sys.executable, "-m", "harness", *map(str, args)],
        cwd=PROJECT, capture_output=True, text=True, timeout=10, **options,
    )


class HarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.root = Path(root.name)
        cls.source = cls.root / "source"
        cls.source.mkdir()
        (cls.source / FIXTURE.parent).mkdir()
        (cls.source / FIXTURE).write_text("Original in the commit.\n")
        def git(*args):
            return subprocess.check_output(
                [GIT, "-C", cls.source, *args],
                env={"PATH": SYSTEM_PATH, "GIT_CONFIG_NOSYSTEM": "1",
                     "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "Offline fixture",
                     "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_NAME": "Offline fixture",
                     "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}, text=True,
            ).strip()

        git("init", "-q", "-b", "fixture")
        git("add", "--", str(FIXTURE))
        git("commit", "-qm", "Fixture")
        cls.revision = git("rev-parse", "HEAD")
        (cls.source / FIXTURE).write_text("Uncommitted source content.\n")

    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)

    def args(self, scenario, *extra, task=TASK):
        return ("run", task, "--repo", self.source, "--revision", self.revision,
                "--runs", self.output, "--scenario", scenario, *extra)

    def result(self, scenario, expected, *extra, task=TASK):
        result = launch(*self.args(scenario, *extra, task=task))
        self.assertEqual(result.returncode, {"PASS": 0, "REJECT": 1, "BLOCKED": 2}[expected],
                         result.stdout + result.stderr)
        directory, = self.output.glob("run-*")
        state = validate("state", json.loads((directory / "state.json").read_text()))
        report = json.loads((directory / "report.json").read_text())
        self.assertEqual((state["phase"], state["decision"]), ("complete", expected))
        self.assertEqual(report["decision"], expected)
        return directory, state

    def test_success_and_exact_binding(self):
        directory, state = self.result("success", "PASS")
        self.assertEqual(state["attempt"], 1)
        self.assertEqual(state["calls"], 2)
        candidate = directory / "round-1/candidate.json"
        evidence = directory / "round-1/evidence.json"
        audit = json.loads((directory / "round-1/audit.json").read_text())
        revision = hashlib.sha256(candidate.read_bytes()).hexdigest()
        evidence_hash = hashlib.sha256(evidence.read_bytes()).hexdigest()
        self.assertEqual(audit["revision"], revision)
        self.assertEqual(audit["evidence_sha256"], evidence_hash)
        self.assertEqual(stat_mode(candidate), 0o400)
        self.assertEqual(stat_mode(evidence), 0o400)
        self.assertEqual((directory / "base" / FIXTURE).read_text(), "Original in the commit.\n")
        self.assertEqual((self.source / FIXTURE).read_text(), "Uncommitted source content.\n")
        self.assertEqual((directory / "round-1/workspace" / FIXTURE).read_text(),
                         "Hello, development harness!\n")

    def test_rejection_then_correction(self):
        directory, state = self.result("correction", "PASS")
        self.assertEqual(state["calls"], 4)
        self.assertEqual(state["attempt"], 2)
        first = json.loads((directory / "round-1/audit.json").read_text())
        self.assertEqual(first["verdict"], "REJECT")
        self.assertTrue(first["findings"][0]["requested_change"])
        self.assertNotEqual(state["rounds"][0]["revision"], state["rounds"][1]["revision"])

    def test_correction_limit(self):
        _, state = self.result("exhaustion", "REJECT")
        self.assertEqual(state["calls"], 6)
        self.assertEqual(state["attempt"], 3)

    def test_malformed(self):
        _, state = self.result("malformed", "BLOCKED")
        self.assertEqual(state["calls"], 1)
        self.assertIn("Malformed", state["reason"])

    def test_revision_mismatch(self):
        _, state = self.result("revision-mismatch", "BLOCKED")
        self.assertEqual(state["calls"], 2)
        self.assertIn("mismatch", state["reason"])

    def test_evidence_mismatch(self):
        _, state = self.result("evidence-mismatch", "BLOCKED")
        self.assertIn("mismatch", state["reason"])

    def test_failed_evidence_cannot_pass(self):
        _, state = self.result("false-pass", "BLOCKED")
        self.assertIn("passing evidence", state["reason"])

    def test_auditor_blocked(self):
        _, state = self.result("audit-blocked", "BLOCKED")
        self.assertEqual(state["calls"], 2)

    def test_unauthorized_request(self):
        directory, state = self.result("unauthorized", "BLOCKED")
        self.assertIn("requires human approval", state["reason"])
        self.assertFalse((directory / "round-1/candidate.json").exists())

    def test_out_of_workspace_edit(self):
        _, state = self.result("unauthorized-edit", "BLOCKED")
        self.assertIn("path policy", state["reason"])

    def test_consequential_task_blocked_before_invocation(self):
        task = json.loads(TASK.read_text())
        task["authority"] = "requires_approval"
        path = self.output / "task.json"
        path.write_text(json.dumps(task))
        _, state = self.result("success", "BLOCKED", task=path)
        self.assertEqual(state["calls"], 0)

    def test_process_failure(self):
        _, state = self.result("execution-failure", "BLOCKED")
        self.assertIn("status 7", state["reason"])

    def test_timeout(self):
        _, state = self.result("timeout", "BLOCKED", "--timeout", "0.1")
        self.assertIn("timed out", state["reason"])

    def test_invocation_budget(self):
        _, state = self.result("correction", "BLOCKED", "--max-agent-calls", "2")
        self.assertEqual(state["calls"], 2)

    def test_live_requires_authorization(self):
        result = launch(*self.args("success", "--adapter", "codex", "--codex-bin", str(self.root / "codex")))
        self.assertEqual(result.returncode, 2)
        self.assertIn("explicit live authorization", result.stderr)
        self.assertFalse(list(self.output.glob("run-*")))

    def test_interrupted_invocation_and_recovery(self):
        with subprocess.Popen(
            [sys.executable, "-m", "harness", *map(str, self.args("timeout"))],
            cwd=PROJECT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as process:
            directory = None
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    candidates = list(self.output.glob("run-*/state.json"))
                    if candidates and json.loads(candidates[0].read_text())["phase"] == "engineer":
                        directory = candidates[0].parent
                        break
                    time.sleep(0.01)
                self.assertIsNotNone(directory)
                self.assertEqual(launch("recover", directory).returncode, 2)
                process.send_signal(signal.SIGINT)
                _, error = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 130, error)
            finally:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                    process.communicate(timeout=5)
        active = json.loads(launch("inspect", directory).stdout)
        self.assertEqual((active["phase"], active["calls"]), ("engineer", 1))
        recovered = json.loads(launch("recover", directory).stdout)
        self.assertEqual((recovered["decision"], recovered["calls"]), ("BLOCKED", 1))
        self.assertIn("No action replayed", recovered["reason"])
        self.assertFalse((directory / "round-1/engineer-response.json").exists())
        self.assertEqual(json.loads(launch("recover", directory).stdout), recovered)

    def test_duplicate_keys_and_non_finite_json(self):
        for data in (b'{"verdict":"REJECT","verdict":"PASS"}', b'{"value":NaN}'):
            with self.subTest(data=data), self.assertRaises(Blocked):
                decode(data)

    def test_qualification_and_preflight_require_an_explicit_codex_binary(self):
        for arguments in (("qualify",), ("preflight", "--codex-home", self.root,
                                        "--model", "example-model")):
            with self.subTest(arguments=arguments):
                result = launch(*arguments)
                self.assertEqual(result.returncode, 2)
                self.assertIn("--codex-bin", result.stderr)

    def test_codex_command_does_not_grant_approval_or_remote_execution(self):
        adapter = CodexAdapter(self.root / "codex", self.output, "example-model", 10)
        argv = adapter.command("-a", "never", "exec")
        self.assertEqual(argv[1:4], ["-a", "never", "exec"])
        profile = next(setting for setting in argv if setting.startswith("permissions.harness="))
        self.assertIn('network={enabled=false}', profile)
        self.assertIn('":root"="deny"', profile)
        self.assertIn('":slash_tmp"="deny"', profile)
        self.assertIn('":tmpdir"="deny"', profile)
        self.assertIn('mcp_servers={}', argv)
        self.assertNotIn("--approve-for-me", argv)
        self.assertNotIn("--ignore-rules", argv)
        self.assertNotIn("--remote", argv)


def stat_mode(path):
    return path.stat().st_mode & 0o777


if __name__ == "__main__":
    unittest.main()
