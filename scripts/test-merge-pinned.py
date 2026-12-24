"""Offline rehearsal driver for the disposable checkout in test-merge.sh."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
GUARD = runpy.run_path(str(HERE / "merge_guard.py"))
WORKER = runpy.run_path(str(HERE / "merge_conflicts.py"))
CHECKPOINT = runpy.run_path(str(HERE / "merge_checkpoint.py"))


def simulate(base: str, tip: str, mode: str, restored: str) -> None:
    """Drive real recovery, interrupt a split group, then recreate its staged baseline."""
    assert mode == "merge" and not restored
    paths = Path("resolver-paths").read_bytes()
    groups = WORKER["group_paths"]([os.fsdecode(p) for p in paths.split(b"\0")[:-1]])
    assert len(paths.split(b"\0")[:-1]) == 21
    resolve = WORKER["resolve"]
    tree = WORKER["git"]("write-tree")
    checkpoint = Path(os.environ["MERGE_CHECKPOINT"])
    scans = []
    attempts = []

    def record(event: str, **fields) -> None:
        if fields.get("value") == "mechanical-retry":
            print(fields["group"], fields["strategy"], fields["reason"])
        GUARD["record"](event, **fields)

    def reply(_base, _tip, scope, group, retry, *, context, region):
        assert _base == base and _tip == tip
        assert set(groups[group]) <= set(context)
        attempts.append((group, len(scope), region))
        if group == "runner-sandbox":
            if len(scope) > 1:
                assert len(attempts) <= 2
                if len(attempts) == 1:
                    assert len(scope) == 5
                    return malformed(scope)
                assert retry in ("invalid-patch", "patch-format", "patch-check")
                return b"x" * (WORKER["REPLY_LIMIT"] + 1)
            if len(attempts) == 4:
                raise KeyboardInterrupt
        changes = []
        for number, path in enumerate(scope, 1):
            for index, match in enumerate(WORKER["regions"](path), 1):
                if region and index != region:
                    continue
                # The custom side is deterministic fixture data, never an approval.
                lines = match[0].splitlines(keepends=True)
                end = next(i for i, line in enumerate(lines) if line.startswith((b"=======", b"|||||||")))
                changes.append(dict(file=number, region=index, text=b"".join(lines[1:end]).decode()))
        return json.dumps(dict(replacements=changes)).encode()

    def run(resume: bool) -> None:
        resolve(base, tip, mode, resume, record, scans.append, set(GUARD["POLICY"]["FILES"]),
                set(GUARD["REASONS"]))

    def malformed(scope: list[str]) -> bytes:
        hunks = []
        for path in scope:
            name = os.fsencode(path)
            hunks.append(b"diff --git a/" + name + b" b/" + name + b"\n--- a/" + name + b"\n+++ b/" + name
                         + b"\n@@ broken hunk\n-stale\n+invalid\n")
        return b"".join(hunks)

    def escaped(*args, **_fields) -> bytes:
        attempts.append(("overreach", 0, 0))
        if len(attempts) > 1:
            raise AssertionError("Unsafe model scope was retried")
        return malformed([*args[2], "UNRELATED_CANARY"])

    # A malformed sixth header is binding even if Git rejects the first hunk.
    Path("resolver-paths").write_bytes(b"".join(os.fsencode(path) + b"\0" for path in groups["runner-sandbox"]))
    with patch.dict(resolve.__globals__, request=escaped):
        try:
            resolve(base, tip, "dry", False, record, scans.append, set(), set())
        except WORKER["ConflictStop"] as error:
            assert "manual review" in str(error)
        else:
            raise AssertionError("Foreign malformed header accepted")
        assert len(attempts) == 1 and not scans and WORKER["git"]("write-tree") == tree
    attempts.clear()
    Path("resolver-paths").write_bytes(paths)

    def mixed(*_args, **_fields) -> bytes:
        attempts.append(("refusal", 0, 0))
        return b'{"replacements":[\nBLOCK incomplete all'

    # A refusal after a broken prefix stops every group and binds the next run.
    with patch.dict(resolve.__globals__, request=mixed):
        for resume in (False, True):
            if resume:
                with redirect_stdout(StringIO()):
                    CHECKPOINT["load"](checkpoint, "load")
            try:
                run(resume)
            except WORKER["ConflictStop"] as error:
                assert "declined" in str(error)
            else:
                raise AssertionError("Mixed refusal accepted")
            assert WORKER["git"]("write-tree") == tree
            assert len(attempts) == 1 and not scans
    attempts.clear()
    # A separate fixture checkpoint exercises success on the same local objects.
    checkpoint = Path.cwd() / "success.pause"
    os.environ["MERGE_CHECKPOINT"] = str(checkpoint)

    with patch.dict(resolve.__globals__, request=reply):
        try:
            run(False)
        except KeyboardInterrupt:
            assert WORKER["git"]("write-tree") == tree
            assert not scans
        else:
            raise AssertionError("Missing simulated interruption")
        with redirect_stdout(StringIO()):
            CHECKPOINT["load"](checkpoint, "load")
        Path("resolver-paths").write_bytes(paths)
        run(True)
        assert len(scans) == len(groups)
        assert attempts[4] == attempts[3] and attempts[4][1] == 1
        assert sum(size > 1 for group, size, _ in attempts if group == "runner-sandbox") == 2
        final = WORKER["git"]("write-tree")
        WORKER["git"]("restore", "--source=" + tree.decode().strip(), "--staged", "--worktree",
                      "--", *[p for scope in groups.values() for p in scope])
        with redirect_stdout(StringIO()):
            CHECKPOINT["load"](checkpoint, "load")
        count = len(attempts)
        run(True)
        assert len(attempts) == count and len(scans) == 2 * len(groups)
        assert WORKER["git"]("write-tree") == final
    counts = CHECKPOINT["read_preview"]()
    assert counts["compose"] == 2 and counts["protected"] > 0 and counts["diagnostics"] >= 200
    print("Preliminary Compose, protected, Git and possible CRLF counts:",
          counts["compose"], counts["protected"], counts["diagnostics"], counts["crlf"])
    print("Offline replay validated 21 conflict inputs,", len(groups), "groups,", len(attempts),
          "simulated requests and", len(scans), "simulated scan calls.")
    GUARD["prepare_candidate"](base)


def preserve(base: str, tip: str, test_mode: str) -> None:
    """Exercise real index preservation with simulated isolated Compose replies."""
    read, host, policy = GUARD["git"], GUARD["HOST"], GUARD["POLICY"]
    before = read("write-tree").decode().strip()
    assert host["held_inputs"](read, base, tip, before, policy), "Unexpected pinned dependency"
    assert not host["pinned"](read, tip, tip)
    assert not host["pinned"](read, base, base)
    assert read("ls-tree", before, "--", host["RELEASE"]) == read("ls-tree", base, "--", host["RELEASE"])
    assert not host["held_inputs"](read, base, base, before, policy)
    read("update-index", "--chmod=+x", "--", host["JEPA"])
    assert not host["held_inputs"](read, base, tip, read("write-tree").decode().strip(), policy)
    read("update-index", "--chmod=-x", "--", host["JEPA"])
    for name in (host["ORB"], policy["BASE"], "scripts/compose_policy.py", "install.sh"):
        path = Path("candidate", name)
        original = path.read_bytes()
        path.write_bytes(original + b"\n# " + host["JEPA"].encode() + b"\n")
        read("add", "--", name)
        assert not host["held_inputs"](read, base, tip, read("write-tree").decode().strip(), policy)
        path.write_bytes(original)
        read("add", "--", name)
    assert read("write-tree").decode().strip() == before
    # A different resolution outside the dependencies cannot grant host review,
    # and must not prevent safe subtraction of the two additions.
    other = Path("candidate/synthetic-note.txt")
    other.write_text("Offline conflict-resolution variation\n")
    read("add", "--", other.name)
    if test_mode == "--offline-pinned":
        with patch.dict(host["pinned"].__globals__, MAIN_TREE="0" * 40):
            assert not host["held_inputs"](read, base, tip, before, policy)
        assert host["held_inputs"](read, base, tip, read("write-tree").decode().strip(), policy)
    if test_mode == "--compose-pinned":
        Path("empty.ignore").touch()
        host["assess_denied"](read, GUARD["render_compose"], policy, GUARD["record"], base, tip,
                              GUARD["diagnostic_support"])
        assert all(not Path("candidate", name).exists() for name in host["DENIED"])
        assert not list(GUARD["compose_findings"](Path("candidate").glob("docker-compose*.yml")))
        print("Three isolated denied renders completed. Eight strict retained models passed.")
        return
    assert test_mode == "--offline-pinned"
    read("restore", "--source=" + tip, "--staged", "--worktree", "--", host["RELEASE"])
    host["preserve_release"](read, base, tip, GUARD["record"])
    assert read("ls-tree", read("write-tree").decode().strip(), "--", host["RELEASE"]) == read(
        "ls-tree", base, "--", host["RELEASE"])
    calls = []

    def unsafe_render(*_args, **_kwargs) -> dict:
        return {"services": {"unknown": {"privileged": True}}}

    original = read("write-tree")
    try:
        host["assess_denied"](read, unsafe_render, policy, GUARD["record"], base, tip, lambda: None)
    except ValueError as error:
        assert "inventory" in str(error)
    else:
        raise AssertionError("A changed service cannot authorize exclusion")
    assert read("write-tree") == original

    def reply(command: list[str]) -> tuple[int, dict]:
        assert command[0] == "docker-compose" and "--no-consistency" in command
        assert command[command.index("--env-file") + 1] == "/dev/null"
        calls.append([command[i + 1] for i, arg in enumerate(command) if arg == "-f"])
        names = ("jepa", "jepa-train", "jepa-fetch") if calls[-1][-1].endswith(host["JEPA"]) else ("artex-data-init",)
        return 0, {"services": {name: {"user": "0:0", "privileged": True} for name in names}}

    with patch.dict(GUARD["render_compose"].__globals__, run=reply):
        host["assess_denied"](read, GUARD["render_compose"], policy, GUARD["record"], base, tip, lambda: None)
    assert calls == [["candidate/" + file for file in combination] for combination in (
        (policy["BASE"], host["JEPA"]), ("docker-compose.ghcr.yml", host["JEPA"]),
        (policy["BASE"], "docker-compose.desktop.yml", host["ORB"]))]
    assert other.is_file()
    assert all(not Path("candidate", file).exists() for file in host["DENIED"])
    assert GUARD["compose_names"](Path("candidate").glob("docker-compose*.yml")) == set(policy["FILES"])
    post = read("write-tree")
    assert read("diff", "--name-only", "--no-renames", "-z", original.decode().strip(),
                post.decode().strip()).split(b"\0")[:-1] == sorted(path.encode() for path in host["DENIED"])
    assert set(read("ls-tree", "-rz", base, "--", *policy["FILES"]).split(b"\0")) == set(
        read("ls-tree", "-rz", post.decode().strip(), "--", *policy["FILES"]).split(b"\0"))
    print("Verified three simulated diagnostic renders and exact subtraction with a different staged tree.")


def downstream(base: str, tip: str) -> None:
    """Exercise the real protected stop and scanner aggregation with inert responses."""
    calls = []

    def fake_run(command: list[str], *_args) -> tuple[int, object]:
        calls.append(command[0])
        if command[0] == "docker-compose":
            assert "--no-consistency" not in command
            return 0, {"services": {"artex-bench": {"network_mode": "host"}}}
        return 0, {"shellcheck": [], "trivy": {"SchemaVersion": 2, "Results": []},
                   "osv-scanner": {"results": []}}[command[0]]

    try:
        with patch.dict(GUARD["scan"].__globals__, run=fake_run, secrets=lambda phase: calls.append("gitleaks")):
            GUARD["scan"](base, "review", tip)
    except GUARD["ReviewStop"] as stop:
        assert "Manual review required" in str(stop)
    else:
        raise AssertionError("Missing protected-path stop")
    events = [json.loads(line) for line in Path(os.environ["MERGE_LOG"]).read_text().splitlines()]
    assert any(e["event"] == "host-review-required" for e in events)
    assert set(calls) == {"gitleaks", "shellcheck", "trivy", "osv-scanner", "docker-compose"}
    assert calls.count("docker-compose") == len(GUARD["POLICY"]["FILES"])
    queue = GUARD["review_queue"](events + [dict(event="complete", result="stopped")])
    assert queue["reason"] == "host-review" and queue["scanner_findings"]
    assert any(f["rule"] == "CP-003" for f in queue["scanner_findings"])
    assert not any(f["rule"] == "CP-009" for f in queue["scanner_findings"])
    print("Pending protected paths", len(queue["protected_paths"]), "and simulated scanner findings",
          len(queue["scanner_findings"]))


if __name__ == "__main__":
    task, *args = sys.argv[1:]
    if task == "inventory":
        GUARD["inventory_conflicts"](*args)
    elif task == "resolve-groups":
        simulate(*args)
    elif task == "preserve":
        preserve(*args)
    elif task == "downstream":
        downstream(*args)
    elif task == "check-crlf":
        GUARD["check_crlf"](*args)
    else:
        sys.exit("Unexpected rehearsal task")
