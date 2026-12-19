"""Run journal and deterministic engineer/auditor state machine."""
import fcntl
from contextlib import contextmanager
from datetime import datetime, timezone

from .contracts import MAX_MESSAGE, Blocked, decode, encode, validate
from .records import durable_write, load
from .verification import check_receipt, execute
from .workspace import (
    apply_edits, candidate_diff, commit_tree, digest, documentation_only, materialize, read_source,
    repository_roots, snapshot, validate_editable_paths, verify,
)

MAX_ATTEMPTS = 3
MAX_DIFF = MAX_MESSAGE * 3


class Journal:
    def __init__(self, directory):
        self.directory = directory

    @contextmanager
    def locked(self):
        with (self.directory / "lock").open("ab") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Blocked("Run is active. Recovery did not change it.") from exc
            yield

    def state(self):
        return validate("state", load(self.directory / "state.json"))

    def save(self, state):
        state["updated_at"] = datetime.now(timezone.utc).isoformat()
        durable_write(self.directory / "state.json", encode(validate("state", state)))

    def record(self, relative, value):
        durable_write(self.directory / relative, encode(value), sealed=True)
        return relative

    def finish(self, state, decision, reason):
        state.update(phase="complete", decision=decision, reason=reason)
        self.save(state)
        self.write_report(state)
        return state

    def write_report(self, state):
        last = state["rounds"][-1] if state["rounds"] else {}
        report = {key: state[key] for key in
                  ("run_id", "task_id", "source", "adapter", "decision", "reason", "calls")}
        report.update(candidate_revision=last.get("revision"), attempts=state["rounds"],
                      evidence_sha256=last.get("evidence_sha256"))
        durable_write(self.directory / "report.json", encode(report))

    def recover(self):
        with self.locked():
            state = self.state()
            if state["phase"] == "complete":
                if not (self.directory / "report.json").exists():
                    self.write_report(state)
                return state
            return self.finish(
                state, "BLOCKED",
                f"Interrupted during {state['phase']}. No action replayed. Operator review required.",
            )


def _invoke(journal, state, adapter, role, request, directory, contract):
    if state["calls"] >= state["max_agent_calls"]:
        raise Blocked("Authorized agent invocation limit reached")
    data = encode(request)
    if len(data) > MAX_MESSAGE * 6:
        raise Blocked("Agent input exceeds the prototype size limit")
    context = directory / role
    context.mkdir(mode=0o700)
    relative = str(directory.relative_to(journal.directory))
    journal.record(f"{relative}/{role}-intent.json", {
        "invocation": state["calls"] + 1, "input_sha256": digest(data),
        "prepared_at": datetime.now(timezone.utc).isoformat(),
    })
    state.update(phase=role, calls=state["calls"] + 1)
    journal.save(state)
    raw = adapter.invoke(role, request, context)
    journal.record(f"{relative}/{role}-response.json",
                   {"size": len(raw), "captured_sha256": digest(raw)})
    result = validate(contract, decode(raw))
    return result, journal.record(f"{relative}/{contract}.json", result)


def _check_audit(audit, revision, evidence_hash, evidence, *, verification_required):
    if audit["revision"] != revision or audit["evidence_sha256"] != evidence_hash:
        raise Blocked("Auditor revision or evidence digest mismatch")
    ids = {check["criterion_id"] for check in evidence["checks"]}
    reviewed = audit["reviewed_criteria"]
    findings = audit["findings"]
    finding_ids = [item["id"] for item in findings]
    if (not audit["summary"].strip() or len(set(reviewed)) != len(reviewed)
            or not set(reviewed) <= ids or len(set(finding_ids)) != len(finding_ids)):
        raise Blocked("Audit summary or criterion coverage is invalid")
    for item in findings:
        if (item["criterion_id"] not in ids
                or not all(item[key].strip() for key in ("id", "evidence", "requested_change"))):
            raise Blocked("Audit finding is incomplete or unactionable")
    if audit["verdict"] == "PASS":
        if findings or set(reviewed) != ids or not all(item["passed"] for item in evidence["checks"]):
            raise Blocked("PASS requires complete coverage, passing evidence and no findings")
        test = evidence.get("executable_check")
        if (verification_required or test is not None) and (test is None or test["status"] != "PASS"):
            raise Blocked("PASS requires passing executable verification")
    elif not findings:
        raise Blocked("A non-PASS audit must describe an actionable finding")


def run(journal, task, repo, revision, adapter, max_calls, *, verification=None):
    if any(journal.directory.resolve().is_relative_to(root) for root in repository_roots(repo)):
        raise Blocked("Run storage must be outside the source repository and its Git directory")
    with journal.locked():
        state = {
            "version": 1, "run_id": journal.directory.name, "task_id": task["id"],
            "source": {"repo": str(repo), "revision": revision}, "adapter": adapter.name,
            "phase": "ready", "attempt": 0, "calls": 0, "max_agent_calls": max_calls,
            "rounds": [], "decision": None, "reason": None,
        }
        journal.save(state)
        journal.record("task.json", task)
        try:
            return _run(journal, state, task, repo, revision, adapter, verification)
        except Blocked as exc:
            return journal.finish(state, "BLOCKED", str(exc))
        except OSError as exc:
            return journal.finish(state, "BLOCKED", f"Local I/O failure (errno {exc.errno})")


def _run(journal, state, task, repo, revision, adapter, verification):
    if task["authority"] != "routine":
        raise Blocked("The task requires a human scope decision before execution")
    tree = commit_tree(repo, revision)
    validate_editable_paths(task, tree)
    docs_only = documentation_only(task, tree)
    if not docs_only and verification is None:
        raise Blocked("This task requires executable verification via --verify-unittest")
    base = files = read_source(repo, revision, task["source_files"], tree=tree)
    snapshot(files)
    materialize(journal.directory / "base", files)
    command = verification.command() if verification else None
    if adapter.name == "codex":
        state["phase"] = "preflight"
        journal.save(state)
        directory = journal.directory / "preflight"
        directory.mkdir(mode=0o700)
        adapter.preflight(directory)
    findings = []
    previous_test = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        directory = journal.directory / f"round-{attempt}"
        directory.mkdir(mode=0o700)
        entry = {"attempt": attempt, "implementation": None, "revision": None,
                 "evidence_sha256": None, "audit": None}
        state["attempt"] = attempt
        state["rounds"].append(entry)
        engineer_request = {"task": task, "attempt": attempt, "files": files,
                            "previous_findings": findings}
        if verification:
            engineer_request["previous_executable_check"] = previous_test
        result, entry["implementation"] = _invoke(
            journal, state, adapter, "engineer", engineer_request, directory, "implementation",
        )
        state["phase"] = "freeze"
        journal.save(state)
        if result["approval_requests"]:
            raise Blocked("Engineer requested an action that requires human approval")
        if result["status"] != "IMPLEMENTED" or not result["summary"].strip():
            raise Blocked("Engineer did not report a completed implementation")
        files = apply_edits(files, result["changes"], task["editable_paths"])
        frozen = snapshot(files)
        candidate_revision = digest(frozen)
        diff = candidate_diff(base, files, revision, candidate_revision)
        if verification is None and any(
            file is not None and file["mode"] != "100644"
            for change in diff["changes"] for file in (change["before"], change["after"])
        ):
            raise Blocked("Documentation-only changes require non-executable files")
        diff_bytes = encode(diff)
        if len(diff_bytes) > MAX_DIFF:
            raise Blocked("Candidate diff exceeds the prototype size limit")
        diff_hash = digest(diff_bytes)
        materialize(directory / "workspace", files)
        durable_write(directory / "candidate.json", frozen, sealed=True)
        durable_write(directory / "diff.json", diff_bytes, sealed=True)
        evidence = verify(task, files, candidate_revision)
        evidence["base_commit"] = revision
        evidence["diff_sha256"] = diff_hash
        binding = None
        test = None
        entry["revision"] = candidate_revision
        if verification:
            binding = {"run_id": state["run_id"], "attempt": attempt, "base_commit": revision,
                       "candidate_revision": candidate_revision, "diff_sha256": diff_hash,
                       "command": command, "timeout_seconds": verification.timeout}
            journal.record(f"round-{attempt}/verification-intent.json", binding)
            state["phase"] = "verification"
            journal.save(state)
            test = execute(directory, repo, tree, diff, binding, verification.timeout)
        evidence["executable_check"] = test
        evidence_bytes = encode(evidence)
        evidence_hash = digest(evidence_bytes)
        durable_write(directory / "evidence.json", evidence_bytes, sealed=True)
        entry["evidence_sha256"] = evidence_hash

        # Read the actual sealed records for transport and check their exact bytes
        # again before honoring any decision.
        def frozen_inputs():
            contents = []
            records = (("candidate.json", candidate_revision, MAX_MESSAGE),
                       ("diff.json", diff_hash, MAX_DIFF),
                       ("evidence.json", evidence_hash, MAX_MESSAGE))
            for name, expected, limit in records:
                with (directory / name).open("rb") as handle:
                    data = handle.read(limit + 1)
                if digest(data) != expected:
                    raise Blocked("Frozen candidate, diff or evidence changed")
                contents.append(decode(data, limit=limit))
            check_receipt(directory, contents[-1].get("executable_check"), binding)
            return contents

        candidate, measured_diff, measured = frozen_inputs()
        if test is not None and test["status"] == "INFRASTRUCTURE_FAILED":
            raise Blocked(f"Executable verification infrastructure failed: {test['reason']}")
        if test is not None and test["status"] == "INCOMPLETE":
            raise Blocked(f"Executable verification incomplete: {test['reason']}")
        audit_request = {"task": task, "attempt": attempt, "candidate": candidate,
                         "revision": candidate_revision, "evidence": measured,
                         "base_commit": revision, "diff": measured_diff,
                         "evidence_sha256": evidence_hash}
        audit, entry["audit"] = _invoke(
            journal, state, adapter, "auditor", audit_request, directory, "audit",
        )
        frozen_inputs()
        _check_audit(audit, candidate_revision, evidence_hash, measured,
                     verification_required=not docs_only or verification is not None)
        if audit["verdict"] == "PASS":
            reason = "Auditor accepted the frozen candidate"
            if test is not None:
                reason += " with passing candidate-process unittest diagnostics"
            return journal.finish(state, "PASS", reason)
        findings = audit["findings"]
        previous_test = measured.get("executable_check")
        if audit["verdict"] == "BLOCKED" or any(item["requires_approval"] for item in findings):
            return journal.finish(state, "BLOCKED", "Audit requires a human decision")
        if attempt == MAX_ATTEMPTS:
            return journal.finish(state, "REJECT", "Two correction cycles exhausted")
        if state["calls"] + 2 > state["max_agent_calls"]:
            return journal.finish(state, "BLOCKED", "Correction requires further authorized calls")
