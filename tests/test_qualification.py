import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness.adapters import COMMAND_BACKEND, SHELL_FREE, CodexAdapter
from harness.contracts import Blocked, encode
from harness.platform_paths import SANDBOX_EXEC
from harness.qualification import CHECKS, EXEC_FLAGS, SANDBOX_FLAGS
from harness.skills import SKILLS_DISABLED
from harness.workspace import digest


def add_system_skills(home):
    root = home / "skills" / ".system"
    skill = root / "example"
    skill.mkdir(parents=True, exist_ok=True)
    (root / ".codex-system-skills.marker").write_text("bundled fixture")
    (skill / "SKILL.md").write_text("bundled instructions")
    return skill


class QualificationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.binary = self.root / "codex"
        self.home = self.root / "approved-home"
        self.home.mkdir()
        self.cache = self.root / "qualifications"
        self.calls = []
        self.skill_probes = []
        self.ignore_skill_setting = False
        self.discover_resident_skills = False
        self.exec_flags = EXEC_FLAGS
        self.shell_enabled = False
        self.empty_status = (1, b"", b"Not logged in\n")
        self.replace_cli("1.2.3-alpha.1", b"original")
        mock = patch("harness.adapters.child", side_effect=self.respond)
        self.addCleanup(mock.stop)
        mock.start()

    def replace_cli(self, version, contents):
        self.version = version
        new = self.root / "update"
        new.write_bytes(contents)
        new.chmod(0o700)
        new.replace(self.binary)

    def adapter(self, *, authorize_live=False):
        return CodexAdapter(self.binary, self.home, "example-model", 10, self.cache,
                            authorize_live=authorize_live)

    def respond(self, argv, *, env, cwd, timeout, allow_failure=False, data=b""):
        if argv[0] == SANDBOX_EXEC:
            return self.render_skills(argv, env, cwd, data)
        self.assertEqual(argv[0], str(self.binary))
        self.assertFalse(data, "Offline checks must send no prompts")
        args = argv[1:]
        self.calls.append((args, Path(env["CODEX_HOME"])))
        if args == ["--version"]:
            text = f"codex-cli {self.version}\n"
        elif args == ["--help"]:
            text = "  -a, --ask-for-approval <MODE>\n  on-request or never\n"
        elif "exec" in args:
            self.assertEqual(args[-1], "--help")
            self.assertEqual(args[:3], ["-a", "never", "exec"])
            self.assertNotEqual(Path(env["CODEX_HOME"]), self.home)
            text = "Usage: codex exec [PROMPT]\nRead stdin and emit JSONL with JSON Schema.\n"
            text += "".join(f"  {flag} <ARG>\n" for flag in self.exec_flags)
        elif args[0] == "sandbox":
            self.assertEqual(args[-1], "--help")
            text = "Usage: codex sandbox [COMMAND]\n"
            text += "".join(f"  {flag} <ARG>\n" for flag in SANDBOX_FLAGS)
        elif args[:2] == ["features", "list"]:
            text = "".join(
                f"{name} stable {str(name == COMMAND_BACKEND or (name == 'shell_tool' and self.shell_enabled)).lower()}\n"
                for name in SHELL_FREE
            )
        elif args[:2] == ["login", "status"]:
            if Path(env["CODEX_HOME"]) == self.home:
                return 0, b"", b"Logged in using ChatGPT\n"
            self.assertIn('cli_auth_credentials_store="file"', args)
            return self.empty_status
        else:
            self.fail(f"Unexpected command {args}")
        return 0, text.encode(), b""

    def render_skills(self, argv, env, cwd, data):
        self.assertIn("(deny network*)", argv[2])
        self.assertEqual(argv[3:6], [str(self.binary), "debug", "prompt-input"])
        self.assertIn('cli_auth_credentials_store="file"', argv)
        self.assertEqual(Path(env["CODEX_HOME"]), cwd)
        self.assertEqual(Path(env["HOME"]), cwd)
        self.assertNotEqual(cwd, self.home)
        self.assertFalse(data)
        self.skill_probes.append(argv[-1])
        output = "Synthetic offline rendering"
        if self.ignore_skill_setting or argv[-1] == "skills.bundled.enabled=true":
            add_system_skills(cwd)
        if (cwd / "skills").exists() and (self.ignore_skill_setting or self.discover_resident_skills
                                         or argv[-1] == "skills.bundled.enabled=true"):
            output = str(cwd / "skills" / ".system")
        return 0, encode([{"content": output}]), b""

    def test_compatible_update_and_cache_reuse(self):
        adapter = self.adapter()
        first, first_path, _ = adapter.qualify()
        self.replace_cli("1.3.0-alpha.1", b"compatible upgrade")
        upgraded, new_path, _ = adapter.qualify()
        self.assertNotEqual(first_path, new_path)
        self.assertEqual(first["binary"]["version"], "1.2.3-alpha.1")
        self.assertEqual(upgraded["binary"]["version"], "1.3.0-alpha.1")
        self.assertEqual(upgraded["binary"]["sha256"], digest(b"compatible upgrade"))
        self.assertEqual(upgraded["decision"], "QUALIFIED")
        self.assertEqual(upgraded["checks"].keys(), CHECKS)
        self.assertEqual(json.loads(new_path.read_text()), upgraded)
        self.calls.clear()
        self.assertEqual(adapter.qualify()[0], upgraded)
        self.assertEqual([args for args, _ in self.calls], [["--version"]])

    def test_effective_executable_path_change_rechecks_cached_qualification(self):
        adapter = self.adapter()
        original, original_path, _ = adapter.qualify()
        self.assertEqual(original["decision"], "QUALIFIED")
        self.shell_enabled = True
        for setting in ("SYSTEM_PATH", "SANDBOX_EXEC", "CAT", "MKDIR", "NC"):
            with self.subTest(setting=setting):
                self.calls.clear()
                with patch(f"harness.adapters.{setting}", str(self.root / "alternate")):
                    updated, updated_path, _ = adapter.qualify()
                self.assertEqual(updated["binary"], original["binary"])
                self.assertNotEqual(updated_path, original_path)
                self.assertNotEqual(updated["policy_sha256"], original["policy_sha256"])
                self.assertEqual(updated["decision"], "BLOCKED")
                self.assertIn("shell_tool", updated["reason"])
                self.assertTrue(any(args[:2] == ["features", "list"] for args, _ in self.calls))

    def test_platform_path_source_change_rechecks_cached_qualification(self):
        adapter = self.adapter()
        original, original_path, _ = adapter.qualify()
        read_bytes = Path.read_bytes

        def changed_source(path):
            content = read_bytes(path)
            if path.name == "platform_paths.py":
                return content + b"\n# Updated platform path policy\n"
            return content

        self.calls.clear()
        with patch.object(Path, "read_bytes", changed_source):
            updated, updated_path, _ = adapter.qualify()
        self.assertEqual(updated["binary"], original["binary"])
        self.assertNotEqual(updated_path, original_path)
        self.assertEqual(updated["decision"], "QUALIFIED")
        self.assertEqual(updated["checks"].keys(), CHECKS)
        self.assertTrue(any(args == ["--help"] for args, _ in self.calls))

    def test_update_missing_required_flag_blocks_before_boundary_or_login(self):
        adapter = self.adapter()
        adapter.qualify()
        self.replace_cli("1.3.0-alpha.1", b"missing schema support")
        self.exec_flags = tuple(flag for flag in EXEC_FLAGS if flag != "--output-schema")
        preflight = self.root / "preflight"
        preflight.mkdir()
        self.calls.clear()
        with patch.object(adapter, "probe_boundaries") as native:
            with self.assertRaisesRegex(Blocked, "implementation_exec"):
                adapter.preflight(preflight)
        native.assert_not_called()
        evidence = json.loads((preflight / "qualification.json").read_text())
        self.assertEqual(evidence["decision"], "BLOCKED")
        self.assertIn("approval_interface", evidence["checks"])
        self.assertFalse(any(home == self.home for _, home in self.calls))

    def test_stale_record_cannot_authorize_changed_bytes_at_same_version(self):
        adapter = self.adapter()
        old, _, _ = adapter.qualify()
        self.replace_cli(self.version, b"same version, changed binary")
        key = digest(encode({
            "binary": {**old["binary"], "sha256": digest(self.binary.read_bytes())},
            "policy_sha256": old["policy_sha256"],
        }))
        stale = self.cache / (key + ".json")
        stale.write_bytes(encode(old))
        self.shell_enabled = True
        updated, path, _ = adapter.qualify()
        self.assertEqual(path, stale)
        self.assertEqual(updated["decision"], "BLOCKED")
        self.assertIn("shell_tool", updated["reason"])
        self.assertNotEqual(updated["binary"]["sha256"], old["binary"]["sha256"])

    def test_incomplete_or_policy_stale_record_is_requalified(self):
        adapter = self.adapter()
        for kind in ("missing check", "old policy", "malformed JSON"):
            with self.subTest(kind=kind):
                record, path, _ = adapter.qualify()
                if kind == "missing check":
                    del record["checks"]["approval_interface"]
                elif kind == "old policy":
                    record["policy_sha256"] = "0" * 64
                path.write_bytes(b"{" if kind == "malformed JSON" else encode(record))
                self.calls.clear()
                self.assertEqual(adapter.qualify()[0]["decision"], "QUALIFIED")
                self.assertTrue(any(args == ["--help"] for args, _ in self.calls))

    def test_unexpected_empty_home_authentication_fails_closed(self):
        self.empty_status = (0, b"", b"Logged in using ChatGPT\n")
        record, _, _ = self.adapter().qualify()
        self.assertEqual(record["decision"], "BLOCKED")
        self.assertIn("logged-out", record["reason"])

    def test_cache_hit_rechecks_native_sandbox_and_dedicated_login(self):
        adapter = self.adapter()
        adapter.qualify()
        self.calls.clear()
        with patch.object(adapter, "probe_boundaries") as native:
            context = self.root / "preflight"
            context.mkdir()
            _, boundary = adapter.preflight(context)
        native.assert_called_once()
        self.assertEqual([args[:2] for args, _ in self.calls],
                         [["--version"], ["features", "list"], ["login", "status"]])
        self.assertEqual(self.calls[-1][1], self.home)
        self.assertEqual(boundary["sandbox"], "verified")
        self.assertEqual(boundary["binary"]["sha256"], digest(b"original"))

    def test_repeatable_preflight_accepts_exact_generated_skills(self):
        adapter = self.adapter()
        self.assertIn(SKILLS_DISABLED, adapter.exec_command("audit", self.root / "result"))
        with patch.object(adapter, "probe_boundaries") as native:
            for attempt in range(3):
                path = self.root / f"preflight-{attempt}"
                path.mkdir()
                _, boundary = adapter.preflight(path)
                evidence = boundary["system_skills"]
                if attempt == 0:
                    self.assertIsNone(evidence["resident_sha256"])
                    add_system_skills(self.home)
                else:
                    self.assertEqual(evidence["resident_sha256"], evidence["reference_sha256"])
                self.assertEqual(evidence["bundled_discovery"], "disabled")
        self.assertEqual(native.call_count, 3)
        self.assertEqual(self.skill_probes,
                         [SKILLS_DISABLED, "skills.bundled.enabled=true", SKILLS_DISABLED] * 3)

    def test_modified_or_unexpected_skills_block_before_dedicated_cli_calls(self):
        for change in ("modified", "extra", "missing", "custom", "symlink", "root symlink",
                       "file hardlink", "marker only"):
            with self.subTest(change=change), tempfile.TemporaryDirectory(dir=self.root) as temp:
                self.home = Path(temp)
                skill = add_system_skills(self.home)
                system = skill.parent
                document = skill / "SKILL.md"
                if change == "modified":
                    document.write_text("changed instructions")
                elif change == "extra":
                    (skill / "unexpected.txt").touch()
                elif change in ("missing", "marker only"):
                    document.unlink()
                    if change == "marker only":
                        skill.rmdir()
                elif change == "custom":
                    (system.parent / "custom-skill").mkdir()
                elif change == "symlink":
                    document.unlink()
                    document.symlink_to(self.binary)
                elif change == "root symlink":
                    moved = self.home / "moved"
                    system.parent.rename(moved)
                    system.parent.symlink_to(moved, target_is_directory=True)
                else:
                    moved = self.root / "outside-skill"
                    document.rename(moved)
                    document.hardlink_to(moved)
                path = self.home / "preflight"
                path.mkdir()
                self.calls.clear()
                with self.assertRaisesRegex(Blocked, "unauthorized or modified skills"):
                    self.adapter().preflight(path)
                self.assertFalse(any(home == self.home for _, home in self.calls))

    def test_ignored_bundled_skill_setting_blocks(self):
        self.ignore_skill_setting = True
        path = self.root / "preflight"
        path.mkdir()
        with self.assertRaisesRegex(Blocked, "did not disable bundled skill installation"):
            self.adapter().preflight(path)
        self.assertFalse(any(home == self.home for _, home in self.calls))

    def test_discovery_of_existing_bundled_skills_blocks(self):
        self.discover_resident_skills = True
        path = self.root / "preflight"
        path.mkdir()
        with self.assertRaisesRegex(Blocked, "did not suppress discovery"):
            self.adapter().preflight(path)
        self.assertFalse(any(home == self.home for _, home in self.calls))

    def test_resident_skill_change_after_preflight_blocks_live_launch(self):
        skill = add_system_skills(self.home)
        adapter = self.adapter(authorize_live=True)
        path = self.root / "preflight"
        path.mkdir()
        with patch.object(adapter, "probe_boundaries"):
            adapter.preflight(path)
        (skill / "SKILL.md").write_text("changed after successful preflight")
        self.calls.clear()
        with self.assertRaisesRegex(Blocked, "unauthorized or modified skills"):
            adapter.invoke("engineer", {}, self.root)
        self.assertEqual(self.calls, [])

    def test_live_adapter_needs_authorization_and_unchanged_executable(self):
        with self.assertRaisesRegex(Blocked, "explicit live authorization"):
            self.adapter().invoke("engineer", {}, self.root)
        adapter = self.adapter(authorize_live=True)
        with self.assertRaisesRegex(Blocked, "successful preflight"):
            adapter.invoke("engineer", {}, self.root)

        with patch.object(adapter, "probe_boundaries"):
            context = self.root / "preflight"
            context.mkdir()
            adapter.preflight(context)
        self.replace_cli(self.version, b"replaced after preflight")
        self.calls.clear()
        with self.assertRaisesRegex(Blocked, "executable changed"):
            adapter.invoke("engineer", {}, self.root)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
