# Development Harness v0.1

A local Python orchestrator for an engineer, an independent auditor, and a human operator. The default adapter is a deterministic offline fixture. Live Codex and executable verification use native macOS sandboxing.

## Setup

Use Python 3.10 or newer and the operating system's Git. Run the Harness directly from the checkout with no Python package installation. Live Codex and candidate-code verification require macOS and a local shell that permits native Seatbelt. Install a trusted Codex CLI separately for live use.

From the checkout, run the offline regression suite. Set the flag shown on macOS to include the native sandbox tests.

```sh
python3 -B -m unittest discover -s tests -v
HARNESS_NATIVE_TESTS=1 python3 -B -m unittest discover -s tests -v
```

## Run offline

```sh
# From the Harness checkout
python3 -B -m unittest discover -s tests -v

runs_dir="$(mktemp -d)"
python3 -B -m harness run examples/greeting.json \
  --repo "$PWD" --revision "$(git rev-parse HEAD)" \
  --runs "$runs_dir" --scenario correction
```

The example changes one fixture file in an isolated workspace. The mock auditor rejects the first draft and the mock engineer uses the returned finding to correct it. The command prints the run directory. Exit codes are 0 for PASS, 1 for REJECT, 2 for BLOCKED, and 130 for an interactive interrupt.

The offline suite also exercises one-round acceptance, correction exhaustion, malformed JSON, revision and evidence mismatches, false PASS, process failure, timeout, interrupted invocation and recovery, unauthorized actions and edit paths, and the live authorization gate.

## Contracts and decisions

| Contract | Meaning |
| --- | --- |
| [Task](harness/contracts/task.json) | Versioned objective, authority classification, explicit Git source and editable file allowlists, and acceptance criteria with unique IDs. |
| [Implementation](harness/contracts/implementation.json) | Status, summary, proposed full-file edits or deletions, and requests for operator approval. |
| [Finding](harness/contracts/finding.json) | ID, criterion ID, evidence, requested change, and whether the change requires operator approval. |
| [Audit](harness/contracts/audit.json) | PASS, REJECT, or BLOCKED, exact candidate revision and evidence hashes, reviewed criterion IDs, summary, and findings. |
| [Run state](harness/contracts/state.json) | Source commit, phase, invocation count, round records, and final decision. |

The harness reads the named regular UTF-8 blobs from a full local Git commit ID. Include every existing editable path in the source projection. The workspace contains the projected source and the approved additions. The auditor gets the pinned commit and `diff.json` with explicit creation, modification, and deletion records. Each record carries exact before and after contents and modes, with a null entry for an absent file.

The candidate revision is the SHA-256 of the exact canonical `candidate.json` bytes, including all candidate paths, modes, and contents. The evidence file binds the candidate, baseline diff, declarative file checks, and the mandatory executable check for code tasks. PASS requires matching digests, passing evidence for every criterion and required test command, complete audit coverage, and zero findings. A REJECT can route actionable findings to two correction rounds. Unresolved findings at the limit produce REJECT. An authority request, incomplete or invalid result, or execution infrastructure failure produces BLOCKED.

Each run keeps `task.json`, atomic `state.json`, and `report.json`. Each round keeps the staged `workspace/`, sealed candidate and evidence records when available, invocation intents, response metadata, and validated results. The sealed snapshot is the candidate of record. Valid audit results with mismatched digests remain available for diagnosis.

### Executable verification for code tasks

Code tasks require `--verify-unittest tests.test_module`. Without it, the harness blocks before invoking an agent, except when every editable path is non-executable Markdown at the repository root or under `docs/`, or the existing `examples/greeting.txt` demo. For those documentation-only runs, the existing edit allowlist and non-executable file modes remain enforced.

The same fixed command runs once per candidate round. The harness copies the pinned Git tree into a fresh disposable checkout and applies the frozen baseline diff. The native macOS sandbox gives the command a read-only checkout and private scratch space, and denies network access and other executables. Use a module that runs with existing Python and the standard library. Docker, databases, third-party packages, and arbitrary commands are outside this verifier's scope.

The bound receipt in `evidence.json` retains the command, exit status, counts by unittest outcome, failed test IDs, and the digest of bounded local `test-output.log`. PASS requires at least one genuine pass and zero skips, expected failures, unexpected successes, errors, or failures. Unittest failures, errors reported by the suite, and unexpected successes go to audit and correction. A suite with exclusions or zero tests is incomplete. Launch errors, timeouts, and invalid or unavailable suites block as infrastructure failures. The receipt labels the results as candidate-process diagnostics. Use a separate, operator-controlled acceptance check when independent behavioral evidence is required. [Verification trust boundary](SECURITY.md#verification-trust-boundary)

### Inspect or recover a run

Set `run_directory` to the path printed by the run command.

```sh
python3 -m harness inspect "$run_directory"
python3 -m harness recover "$run_directory"
```

Inspect is read-only. Recover refuses an active run and closes an interrupted run as BLOCKED without repeating an invocation. Review the saved records and start a new run only with fresh authorization where applicable. A worker or an external request may outlive a hard process kill. Check with the operator before starting a replacement live run.

## Codex compatibility qualification

From the checkout, set `codex_bin` to the trusted executable on this host. The example assumes the trusted CLI is available on your shell's PATH. Qualification can run before login.

```sh
codex_bin="$(command -v codex)"
codex_home="$HOME/.codex-harness-live"
runs_dir="$HOME/development-harness-runs"
qualification_dir="$runs_dir/qualifications"
model='REPLACE_WITH_APPROVED_MODEL_ID'
mkdir -p -m 700 "$runs_dir"

python3 -B -m harness qualify \
  --codex-bin "$codex_bin" --qualification-dir "$qualification_dir"
```

If this host needs a new dedicated login, the operator can create the home and sign in after approving the account. This is a separate interactive step.

```sh
mkdir -p -m 700 "$codex_home"
CODEX_HOME="$codex_home" "$codex_bin" login
```

With qualification complete and the dedicated login in place, set `model` to the approved identifier and run preflight in the same shell. It performs no inference.

```sh
python3 -B -m harness preflight \
  --codex-bin "$codex_bin" --codex-home "$codex_home" --model "$model" \
  --qualification-dir "$qualification_dir"
```

Qualification uses fixed offline commands against the operator-selected Codex binary. It checks the global approval option, parses both agent command lines with `--help`, verifies the documented stdin, JSONL, schema and final-message options, checks the local schemas, checks effective tool settings, and confirms that `login status` reports logged out with an empty credential store. It sends no task data or provider requests. Pass the path to a trusted Codex executable with `--codex-bin`.

Evidence records include the version, resolved executable path, executable SHA-256, policy and schema fingerprint, timestamp, check digests, and decision. Preflight automatically reruns offline qualification on an upgrade, a same-version rebuild with different bytes, or stale or incomplete evidence. A missing capability produces BLOCKED. A reusable record establishes offline CLI compatibility. Each preflight still rechecks effective tool settings in the dedicated Codex home, native sandbox behavior, and local login. Live runs retain `preflight/qualification.json` and, on successful preflight, `preflight/boundary.json`. The binary and policy are rechecked around each live invocation.

Nested Seatbelt may be unavailable in a managed shell. The command-tool switch `shell_tool` must report disabled. The `unified_exec` backend may still report enabled when only managed policy can disable it. The harness retains the disable request for both and keeps native sandbox checks mandatory. [CLI reference](https://developers.openai.com/codex/cli/reference) · [Configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference) · [Permissions profiles](https://learn.chatgpt.com/docs/permissions)

Standalone qualification and preflight default to `~/.cache/development-harness/codex`. A live run defaults to `qualifications/` under `--runs`. Pass the same `--qualification-dir` to share evidence. The directory should be private, operator-controlled, and outside the source repository. Provider availability and actual model output against both schemas require the separately authorized demo. [Non-interactive mode](https://developers.openai.com/codex/noninteractive)

### Reusing a dedicated Codex home

The harness sets `skills.bundled.enabled=false`. Each preflight checks in a fresh, network-denied temporary home that the qualified CLI skips bundled skill installation and discovery with this setting. It generates a clean reference with bundled skills enabled, then tests discovery again with those files present. The preflight accepts a dedicated home with no skills directory or an exact match to that reference under `skills/.system`. Modified, missing or extra entries, symlinks, and hard links cause `BLOCKED`. Preflight records the reference and resident tree hashes in `boundary.json` and leaves the dedicated home's skills untouched.

## First controlled live demo

Complete qualification and preflight above in the same shell. Approve the synthetic fixture for transfer to the provider, the account, the model, and any spend before launching the demo.

```sh
python3 -B -m harness run examples/greeting.json \
  --repo "$PWD" --revision "$(git rev-parse HEAD)" --runs "$runs_dir" \
  --adapter codex --codex-bin "$codex_bin" --codex-home "$codex_home" \
  --qualification-dir "$qualification_dir" \
  --model "$model" --timeout 120 --max-agent-calls 2 --authorize-live
```

The demo authorizes at most two CLI invocations, one engineer and one auditor. The limit counts launches. Provider billing follows the approved account and budget. The harness repeats preflight inside the run and stops on failure. Inspect the qualification and boundary records, `report.json`, the audit verdict, and both candidate and evidence digests.

Before running a code task, select a specific local commit, review a secret-free allowlist and editable paths, and choose the focused unittest module to verify each candidate. Review [the security model](SECURITY.md) before enabling live inference.

## License

[MIT License](LICENSE). The license covers the Development Harness software and documentation distributed in this repository.
