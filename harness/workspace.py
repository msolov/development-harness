"""Read a local Git revision and materialize bounded, explicit file edits."""
import hashlib
import os
import re
import subprocess
import unicodedata
from pathlib import Path
from typing import NamedTuple

from .contracts import MAX_MESSAGE, Blocked, encode
from .platform_paths import GIT, SYSTEM_PATH

REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
PART = re.compile(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,95}\Z")
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10))}
GIT_ENV = {"PATH": SYSTEM_PATH, "LANG": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_OPTIONAL_LOCKS": "0",
           "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0"}
MAX_CHECKOUT_BYTES = 64 * 1024 * 1024
REGULAR_MODES = {"100644", "100755"}


class TreeEntry(NamedTuple):
    mode: str
    oid: str
    size: int


def safe_path(name):
    if (len(name) > 250 or any(not PART.fullmatch(part) or part.endswith(".")
                              or part.lower().split(".")[0] in RESERVED
                              for part in name.split("/"))):
        raise Blocked("A file path is outside the supported path policy")
    return name


def task_policy(task):
    if task["version"] != 1 or not task["id"].strip() or not task["objective"].strip():
        raise Blocked("Task needs a version, identifier and objective")
    source, edits = task["source_files"], task["editable_paths"]
    if len(source) > 64 or len(edits) > 64 or len(set(source)) != len(source) or len(set(edits)) != len(edits):
        raise Blocked("Duplicate or excessive task paths")
    files = {safe_path(name).lower() for name in source + edits}
    if len(files) != len(set(source + edits)) or any(
        "/".join(name.split("/")[:i]) in files
        for name in files for i in range(1, len(name.split("/")))
    ):
        raise Blocked("Task paths collide")
    # Require consistent directory casing on case-insensitive volumes as well.
    directories = {}
    for name in source + edits:
        for parent in Path(name).parents:
            previous = directories.setdefault(str(parent).lower(), str(parent))
            if previous != str(parent):
                raise Blocked("Task directory names collide")
    criteria = task["acceptance_criteria"]
    ids = [item["id"] for item in criteria]
    if not ids or len(ids) > 64 or len(ids) != len(set(ids)):
        raise Blocked("Provide unique acceptance criteria")
    for item in criteria:
        check = item["check"]
        if (not item["id"].strip() or not item["description"].strip()
                or safe_path(check["path"]) not in set(source + edits)
                or (check["kind"] == "file_absent" and check["value"])
                or (check["kind"] == "file_contains" and not check["value"])):
            raise Blocked("Invalid acceptance check")


def git(repo, *args, data=None):
    try:
        return subprocess.run(
            [GIT, "--no-optional-locks", "-C", str(repo), *args],
            env=GIT_ENV, input=data, stdin=subprocess.DEVNULL if data is None else None,
            capture_output=True, check=True, timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise Blocked("Could not read the requested local Git revision") from exc


def repository_roots(repo):
    roots = [Path(git(repo, "rev-parse", "--path-format=absolute", option).decode().strip()).resolve()
             for option in ("--git-dir", "--git-common-dir")]
    if git(repo, "rev-parse", "--is-bare-repository").strip() == b"false":
        roots.append(Path(git(repo, "rev-parse", "--show-toplevel").decode().strip()).resolve())
    return roots


def commit_tree(repo, revision):
    if not REVISION.fullmatch(revision) or not repo.is_dir():
        raise Blocked("Provide a local Git directory and a full commit ID")
    if git(repo, "rev-parse", "--verify", revision + "^{commit}").strip() != revision.encode():
        raise Blocked("Source revision must name the commit itself")
    entries = {}
    for line in git(repo, "ls-tree", "-rlz", "--full-tree", revision).split(b"\0"):
        if not line:
            continue
        metadata, path = line.split(b"\t", 1)
        mode, _, oid, size = metadata.decode("ascii").split()
        entries[path.decode("utf-8", errors="surrogateescape")] = TreeEntry(
            mode, oid, -1 if size == "-" else int(size))
    return entries


def _path_key(path):
    return unicodedata.normalize("NFC", path.casefold())


def validate_editable_paths(task, tree):
    tracked = {}
    directories = {}
    for path in tree:
        tracked.setdefault(_path_key(path), set()).add(path)
        for parent in Path(path).parents:
            directories.setdefault(_path_key(str(parent)), set()).add(str(parent))
    source = set(task["source_files"])
    for path in task["editable_paths"]:
        existing = tracked.get(_path_key(path))
        if existing is not None and (existing != {path} or path not in source):
            raise Blocked(f"Existing editable path must be in the source projection: {path}")
        if _path_key(path) in directories or any(
            _path_key(str(parent)) in tracked
            or directories.get(_path_key(str(parent)), {str(parent)}) != {str(parent)}
            for parent in Path(path).parents
        ):
            raise Blocked(f"Editable path conflicts with the pinned Git tree: {path}")


def documentation_only(task, tree):
    """Limit the test-free path to non-executable documentation and text examples."""
    paths = task["editable_paths"]
    for name in paths:
        path = Path(safe_path(name))
        markdown = path.suffix == ".md" and (len(path.parts) == 1 or path.parts[0] == "docs")
        demo = name == "examples/greeting.txt"
        if not (markdown or demo) or (name in tree and tree[name].mode != "100644"):
            return False
    return bool(paths)


def read_source(repo, revision, paths, *, tree=None):
    if tree is None:
        tree = commit_tree(repo, revision)
    files = {}
    total_size = 0
    for path in paths:
        entry = tree.get(path)
        if entry is None or entry.mode not in REGULAR_MODES:
            raise Blocked("Source paths must name regular tracked files")
        total_size += entry.size
        if total_size > MAX_MESSAGE:
            raise Blocked("Source files exceed the prototype size limit")
        try:
            content = git(repo, "cat-file", "blob", entry.oid).decode("utf-8")
        except UnicodeError as exc:
            raise Blocked("Source files must be UTF-8 text") from exc
        if "\0" in content:
            raise Blocked("Source files must be UTF-8 text")
        files[path] = {"mode": entry.mode, "contents": content}
    return files


def candidate_diff(base, candidate, base_commit, revision):
    changes = []
    for path in sorted(base.keys() | candidate.keys()):
        before, after = base.get(path), candidate.get(path)
        if before != after:
            operation = "create" if before is None else "delete" if after is None else "modify"
            changes.append({"path": path, "operation": operation, "before": before, "after": after})
    return {"base_commit": base_commit, "candidate_revision": revision, "changes": changes}


def test_checkout(directory, repo, tree, changes):
    """Copy exact Git blob bytes and apply the frozen diff, without Git metadata."""
    if sum(entry.size for entry in tree.values()) > MAX_CHECKOUT_BYTES or len(tree) > 4096:
        raise Blocked("Test checkout exceeds the size limit")
    seen = {}
    for path in tree:
        if any(0xDC80 <= ord(character) <= 0xDCFF for character in path):
            raise Blocked("Test checkout requires UTF-8 paths")
        parts = path.split("/")
        if any(part in ("", ".", "..") or _path_key(part).rstrip(" .") == ".git" for part in parts):
            raise Blocked("Test checkout contains an unsafe path")
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            if seen.setdefault(_path_key(prefix), prefix) != prefix:
                raise Blocked("Test checkout paths collide")
        if tree[path].mode not in REGULAR_MODES:
            raise Blocked("Test checkout requires regular tracked files")
    blob_ids = sorted({entry.oid for entry in tree.values()})
    data = git(repo, "cat-file", "--batch", data="".join(oid + "\n" for oid in blob_ids).encode())
    blobs = {}
    offset = 0
    for oid in blob_ids:
        end = data.index(b"\n", offset)
        object_id, kind, size = data[offset:end].decode("ascii").split()
        offset = end + 1 + int(size)
        if object_id != oid or kind != "blob" or data[offset:offset + 1] != b"\n":
            raise Blocked("Test checkout blob response is invalid")
        blobs[oid] = data[end + 1:offset]
        offset += 1
    files = {path: {"mode": entry.mode, "contents": blobs[entry.oid]} for path, entry in tree.items()}
    for change in changes:
        path, before, after = change["path"], change["before"], change["after"]
        existing = files.get(path)
        expected = None if before is None else {**before, "contents": before["contents"].encode("utf-8")}
        if existing != expected:
            raise Blocked("Test checkout base disagrees with the frozen diff")
        if after is None:
            del files[path]
        else:
            files[path] = after
    materialize(directory, files, durable=False)


def apply_edits(files, changes, allowed):
    updated = files.copy()
    seen = set()
    for edit in changes:
        name = safe_path(edit["path"])
        if name not in allowed or name in seen:
            raise Blocked("Engineer requested an unauthorized or duplicate edit")
        seen.add(name)
        if edit["op"] == "delete":
            if edit["contents"] or name not in updated:
                raise Blocked("Invalid file deletion")
            del updated[name]
        else:
            if "\0" in edit["contents"]:
                raise Blocked("Binary edits are outside the prototype policy")
            mode = updated.get(name, {}).get("mode", "100644")
            updated[name] = {"mode": mode, "contents": edit["contents"]}
    return updated


def materialize(directory, files, *, durable=True):
    directory.mkdir(mode=0o700)
    for name, entry in files.items():
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as handle:
            content = entry["contents"]
            handle.write(content.encode("utf-8") if isinstance(content, str) else content)
            if durable:
                handle.flush()
                os.fsync(handle.fileno())
        target.chmod(0o700 if entry["mode"] == "100755" else 0o600)


def snapshot(files):
    raw = encode({"format": "text-tree-v1", "files": files})
    if len(raw) > MAX_MESSAGE:
        raise Blocked("Candidate exceeds the prototype size limit")
    return raw


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(task, files, revision):
    checks = []
    for item in task["acceptance_criteria"]:
        check = item["check"]
        actual = files.get(check["path"])
        text = actual["contents"] if actual else None
        if check["kind"] == "file_equals":
            passed = text == check["value"]
        elif check["kind"] == "file_contains":
            passed = text is not None and check["value"] in text
        else:
            passed = text is None
        checks.append({"criterion_id": item["id"], "check": check, "passed": passed,
                       "actual_sha256": None if text is None else digest(text.encode("utf-8"))})
    return {"revision": revision, "checks": checks}
