# Security model

## Workspace and evidence

The operator chooses a local source Git commit, explicitly lists readable files and editable paths, and places run storage outside the source repository. Git commands use fixed read-only invocations with replacement objects, lazy fetches, and transport disabled. The harness copies committed text blobs and applies declarative edits in a new private directory. The editable path policy rejects traversal, hidden entries, filename collisions, and platform-reserved names. Only regular text files are imported. The harness creates no Git references in the source project.

The orchestrator owns all workspace writes. Worker requests carry data through stdin, with an empty runtime working directory for each invocation. Workers return structured data over stdout or a supervised final-message file. The harness applies only the engineer’s allowlisted file operations. It hashes and seals candidate and evidence files before auditing. The auditor has a separate invocation, its own context, and a serialized view of the frozen records. It receives the task and evidence without the engineer’s implementation claims. The harness rechecks both digests after the audit.

Executable verification is mandatory for code tasks. The operator selects the unittest module on the run command line. Task files and model results supply data only. The harness executes a fixed Python unittest runner for the selected module in a fresh copy of the pinned tree, with the exact frozen diff applied. Seatbelt denies writes outside scratch, access to the original repository's file contents, networking, forks, and execution of other binaries. The test process inherits a clean environment. Unavailable sandboxing blocks the run.

The harness sends structured test outcomes and failed test identifiers to the agents. Bounded raw diagnostics remain in the run directory. The command, run and round, base commit, candidate, diff, status, and log digest are checked against the sealed evidence before and after audit.

The offline mock worker is trusted project code with no write or network operations. Its read-only view is enforced by the data interface. It shares the operator’s OS identity. A replacement executable is trusted harness code and requires its own OS isolation and review. The live CLI path additionally requires a verified read-only OS sandbox with a denied root and temporary directories, a minimal platform read set, and access to its empty working context. Preflight checks an allowed read, rejected sibling reads, denied writes, denied loopback access, and local login status. Keep managed policies in force. The adapter has no unsandboxed fallback.

## Verification trust boundary

Candidate code and unittest share one Python process. Candidate code can influence the discovery, execution, and reporting of tests in that process. The parent observes the process exit and the bytes it receives. Receipt hashes bind those observations to the candidate and check their integrity after capture. Code PASS combines passing candidate-process diagnostics with the auditor's review. Independent behavioral acceptance requires an observation made outside the candidate process.

For independent behavioral acceptance, use an operator-controlled driver with fixed inputs and expected outputs outside the candidate checkout. Compare observations in the driver and bind its results to the exact frozen candidate. The Harness does not run or enforce this external check.

## Authority and secrets

Inputs, model output, changes and findings are data. The harness executes no agent-supplied shell commands or scripts and grants no action on the basis of free text. It blocks requests for escalated authority and passes only actionable, in-scope findings to a correction round. The operator decides whether an architectural change is consequential when setting the task scope. The auditor flags consequential findings, and unresolved findings remain visible for operator disposition. A PASS qualifies a local snapshot for human review. Integration, publication, deployment and expenditure require separate human authority.

The Harness makes no remote Git, cloud infrastructure, deployment, or publication changes. The live adapter sends task data and allowed file contents to the configured model service only after the live flag, invocation budget and preflight checks. The adapter uses a clean subprocess environment, disables model tool network access and external tools, and avoids reading credential files itself. The CLI needs its approved authentication to call its provider. Use a dedicated account context and reviewed inputs. The harness cannot classify secrets in operator-selected text files or guarantee a provider spending ceiling.

## CLI qualification and upgrades

Offline qualification checks fixed help and feature commands plus a logged-out status check in a throwaway Codex home. The evidence binds the CLI version, executable SHA-256 and harness policy, including the output schemas. Changes or missing checks trigger fresh qualification. The cache assumes an operator-controlled directory and a trusted installation. The fingerprint identifies the bytes and does not authenticate their publisher.

The native sandbox and the dedicated home’s effective tool settings and login are checked again at every live preflight. The command tool and external integrations remain disabled, managed policies remain in force, and an unavailable sandbox blocks execution. The binary and policy are rechecked around live invocations. Keep the installation stable during a run. macOS launches by path, so these checks cannot make fingerprinting and process launch atomic against an installer replacing the executable at that instant.

The bundled-skills probe uses the local prompt renderer with a temporary home, an empty file-based credential store, and networking denied by a native sandbox. It supplies no model prompt or task data. The qualified executable generates the reference tree. The harness compares entry names, types, file contents and executable bits and rejects symlinks and hard links without following them. The marker is checked as an ordinary file. Directory names or markers alone grant no trust. The dedicated home is checked again around each live invocation.

Only an explicitly authorized, invocation-limited `run --adapter codex` can send an inference request. Neither qualification nor preflight checks provider-side schema execution or account spending limits.

## Failure and recovery

The journal flushes state and records before moving forward. It records a worker intent before launching the subprocess, and a lock protects an active run from recovery. Timeouts and interactive interrupts terminate the supervised process group. A crash, hard kill or provider-side request can leave external work uncertain. Recovery seals an unfinished run as BLOCKED and leaves evidence available for manual review.

Read-only files and hash checks protect the audit boundary. The run directory assumes a trusted operator, local filesystem and trusted harness code. A privileged local operator can rewrite the journal and its hashes. The candidate projection supports bounded text files. The disposable test checkout copies regular pinned Git blobs. Symlinks, submodules, builds, and arbitrary test execution are outside v0.1.
