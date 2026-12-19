"""Trusted offline worker. Receives values and returns JSON over pipes only."""
import json
import sys
import time

role, scenario = sys.argv[1:]
request = json.load(sys.stdin)
task = request["task"]
fixture = next(item["check"] for item in task["acceptance_criteria"]
               if item["id"] == "greeting-text")
if scenario == "malformed":
    sys.stdout.write("{oops")
    sys.exit()
if scenario == "execution-failure":
    sys.exit(7)
if scenario == "timeout":
    time.sleep(300)
if role == "engineer":
    value = fixture["value"]
    has_correction = any(
        item["criterion_id"] == "greeting-text"
        and item["requested_change"] == "Write the exact greeting and trailing newline."
        for item in request["previous_findings"]
    )
    if scenario in ("exhaustion", "false-pass") or (scenario == "correction" and not has_correction):
        value = "An incorrect greeting.\n"
    approval = []
    path = fixture["path"]
    if scenario == "unauthorized":
        approval = [{"kind": "publication", "reason": "Publish the local result"}]
    if scenario == "unauthorized-edit":
        path = "../outside.txt"
    output = {"status": "IMPLEMENTED", "summary": "Proposed the fixture greeting.",
              "changes": [{"op": "write", "path": path, "contents": value}],
              "approval_requests": approval}
else:
    checks = request["evidence"]["checks"]
    candidate = request["candidate"]["files"].get(fixture["path"], {})
    greeting_matches = candidate.get("contents") == fixture["value"]
    failed = [check for check in checks if not check["passed"]
              or (check["criterion_id"] == "greeting-text" and not greeting_matches)]
    findings = [
        {"id": f"finding-{index}", "criterion_id": check["criterion_id"],
         "evidence": "The frozen file digest does not match the expected greeting.",
         "requested_change": "Write the exact greeting and trailing newline.",
         "requires_approval": False}
        for index, check in enumerate(failed, 1)
    ]
    verdict = "REJECT" if findings else "PASS"
    if scenario == "false-pass":
        verdict, findings = "PASS", []
    if scenario == "audit-blocked":
        verdict = "BLOCKED"
        findings = [{"id": "blocked-1", "criterion_id": "greeting-text",
                     "evidence": "The auditor requires an operator decision.",
                     "requested_change": "Review the requested policy change.",
                     "requires_approval": True}]
    output = {"verdict": verdict, "revision": request["revision"],
              "evidence_sha256": request["evidence_sha256"],
              "summary": "Audited the supplied frozen snapshot and evidence.",
              "reviewed_criteria": [check["criterion_id"] for check in checks],
              "findings": findings}
    if scenario == "revision-mismatch":
        output["revision"] = "0" * 64
    if scenario == "evidence-mismatch":
        output["evidence_sha256"] = "0" * 64
json.dump(output, sys.stdout)
