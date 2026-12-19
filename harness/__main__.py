"""Command-line interface for local runs and operator recovery."""
import argparse
import json
import math
import sys
import tempfile
from pathlib import Path

from .adapters import MOCK_SCENARIOS, CodexAdapter, MockAdapter, check_boundary
from .contracts import Blocked, validate
from .qualification import DEFAULT_CACHE
from .records import load
from .run import Journal, run
from .verification import Verification
from .workspace import repository_roots, task_policy

EXIT = {"PASS": 0, "REJECT": 1, "BLOCKED": 2, None: 3}


def codex_options(parser):
    parser.add_argument("--codex-bin", type=Path, help="Select the trusted local Codex executable")
    parser.add_argument("--qualification-dir", type=Path)


def live_options(parser):
    codex_options(parser)
    parser.add_argument("--codex-home", type=Path)
    parser.add_argument("--model")
    parser.add_argument("--timeout", type=float, default=120)


def live_adapter(args, qualification_dir, *, authorize_live=False):
    if args.codex_bin is None or args.codex_home is None or not args.model:
        raise Blocked("Codex preflight and live runs require --codex-bin, --codex-home and --model")
    return CodexAdapter(args.codex_bin, args.codex_home, args.model, args.timeout,
                        qualification_dir, authorize_live=authorize_live)


def options(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    execute = commands.add_parser("run", help="Run a task against a local Git commit")
    execute.add_argument("task", type=Path)
    execute.add_argument("--repo", type=Path, required=True)
    execute.add_argument("--revision", required=True)
    execute.add_argument("--runs", type=Path, required=True)
    execute.add_argument("--adapter", choices=("mock", "codex"), default="mock")
    execute.add_argument("--scenario", choices=MOCK_SCENARIOS, default="success")
    execute.add_argument("--authorize-live", action="store_true")
    execute.add_argument("--max-agent-calls", type=int)
    execute.add_argument("--verify-unittest", metavar="MODULE",
                         help="Authorize one fixed unittest module per candidate round")
    execute.add_argument("--test-timeout", type=float, default=60)
    live_options(execute)
    for action in ("inspect", "recover"):
        commands.add_parser(action).add_argument("directory", type=Path)
    codex_options(commands.add_parser("qualify", help="Check Codex CLI compatibility offline"))
    live_options(commands.add_parser("preflight", help="Check the CLI and sandbox without inference"))
    return parser.parse_args(argv)


def main(argv=None):
    args = options(argv)
    try:
        if args.command in ("inspect", "recover"):
            journal = Journal(args.directory.resolve())
            state = journal.state() if args.command == "inspect" else journal.recover()
            print(json.dumps(state, indent=2))
            return 0
        if args.command == "qualify":
            if args.codex_bin is None:
                raise Blocked("Qualification requires --codex-bin")
            adapter = CodexAdapter(args.codex_bin, None, None, 10,
                                   args.qualification_dir or DEFAULT_CACHE)
            record, evidence, _ = adapter.qualify()
            print(f"Qualification evidence {evidence}", flush=True)
            if record["decision"] != "QUALIFIED":
                raise Blocked(record["reason"])
            print(f"QUALIFIED offline — Codex {record['binary']['version']}")
            return 0
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise Blocked("Timeout must be a finite positive number")
        if args.command == "preflight":
            path = check_boundary(live_adapter(args, args.qualification_dir or DEFAULT_CACHE))
            print(f"Codex CLI, sandbox boundary and local login checks passed. Evidence {path}")
            return 0
        task = validate("task", load(args.task))
        task_policy(task)
        verification = (Verification(args.verify_unittest, args.test_timeout)
                        if args.verify_unittest is not None else None)
        if args.adapter == "codex":
            if not args.authorize_live or args.max_agent_calls is None:
                raise Blocked("Codex execution requires explicit live authorization and an invocation limit")
        max_calls = 6 if args.max_agent_calls is None else args.max_agent_calls
        if not 1 <= max_calls <= 6:
            raise Blocked("Invocation limit must be between one and six")

        repo = args.repo.resolve(strict=True)
        roots = repository_roots(repo)
        runs = args.runs.resolve()
        if any(runs.is_relative_to(root) for root in roots):
            raise Blocked("Run storage must be outside the source repository and its Git directory")
        if args.adapter == "codex":
            cache = (args.qualification_dir or runs / "qualifications").resolve()
            if any(cache.is_relative_to(root) for root in roots):
                raise Blocked("Qualification storage must be outside the source repository")
            adapter = live_adapter(args, cache, authorize_live=True)
        else:
            adapter = MockAdapter(args.scenario, args.timeout)
        runs.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="run-", dir=runs))
        print(f"Run directory {directory}", flush=True)
        state = run(Journal(directory), task, repo, args.revision, adapter, max_calls,
                    verification=verification)
        print(f"{state['decision']} — {state['reason']}")
        return EXIT[state["decision"]]
    except (Blocked, OSError) as exc:
        print(f"BLOCKED — {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted. Use recover on the reported run directory.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
