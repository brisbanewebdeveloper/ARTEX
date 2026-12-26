"""Offline rehearsal driver for the disposable checkout in test-merge.sh."""
from contextlib import chdir, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
GUARD = runpy.run_path(str(HERE / "merge_guard.py"))
WORKER = runpy.run_path(str(HERE / "merge_conflicts.py"))
CHECKPOINT = runpy.run_path(str(HERE / "merge_checkpoint.py"))


def legacy_refusal(groups: dict, tree: bytes, tip: str, proof: dict) -> None:
    """Exercise the installed supervisor against a private, pre-investigation checkpoint."""
    base = WORKER["REVIEWED_CUSTOM"]
    runner = WORKER["RUNNER"]
    independent = [name for name in groups if name != runner and name != "helm" and not name.startswith("compose-")]
    assert len(independent) == 8 and len(groups) - len(independent) - 1 == 6
    empty = WORKER["sha256"](b"").hexdigest()
    results = {key: dict(kind="patch", data="ZmFrZQ==", requires=empty) for key in independent}
    results[runner] = dict(kind="declined", data=["dependency", 5], requires=empty)
    document = dict(version=2, pins=[base, tip], groups=groups, results=results,
                    baseline=tree.decode().strip(), preview={})
    state = Path("candidate/.git/artex-merge.pause")
    CHECKPOINT["save"](state, base, tip, "conflicts", json.dumps(document).encode())
    original = state.read_bytes()
    index = Path("candidate/.git/index").read_bytes()
    head = WORKER["git"]("rev-parse", "HEAD")

    def inspect() -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", str(HERE / "merge_guard.py"), "run", "--diagnose-dependency"],
                              cwd="candidate", capture_output=True, check=False, timeout=15)

    report = inspect()
    assert report.returncode == 0, report.stderr
    assert b"Groups to revalidate 8" in report.stdout and b"waiting for runner review 6" in report.stdout
    assert proof["seed"].encode() in report.stdout and proof["proposal"].encode() in report.stdout
    assert b"BLOCK dependency 5 retained" in report.stdout and b"ZmFrZQ" not in report.stdout
    assert original == state.read_bytes() and index == Path("candidate/.git/index").read_bytes()
    assert head == WORKER["git"]("rev-parse", "HEAD")
    assert not Path("candidate/conflict-progress.json").exists()
    assert not Path("candidate/.git/merge-reports").exists()
    results[runner]["data"][1] = 0
    CHECKPOINT["save"](state, base, tip, "conflicts", json.dumps(document).encode())
    assert inspect().returncode != 0
    state.unlink()
    print("Read-only legacy dependency diagnosis verified: eight saved, six waiting, refusal preserved.")


def reviewed_descendant(base: str, tip: str, proposal: bytes) -> None:
    """Reproduce the approved one-method edit in an independent, disposable index."""
    read, target = WORKER["git"], WORKER["TEST"]
    local = read("cat-file", "blob", WORKER["REVIEWED_CUSTOM"] + ":" + target)
    incoming = read("cat-file", "blob", tip + ":" + target)
    seed, _ = WORKER["cancellation_seed"](local, incoming)
    with patch.dict(os.environ, GIT_INDEX_FILE=str(Path("seed.index").resolve())):
        read("read-tree", base)
        blob = subprocess.check_output(["git", "-C", "candidate", "hash-object", "-w", "--stdin"], input=seed)
        read("update-index", "--cacheinfo", "100644", blob.decode().strip(), target)
        reviewed = read("commit-tree", read("write-tree").decode().strip(), "-p", base, "-m", "seed").decode().strip()
    verified, output = WORKER["runner_proof"](read, reviewed, tip)
    assert verified["corrected"] and output == proposal
    # Same checkout labels and merge command as the real worker. The second
    # disposable repository borrows only local, already-fetched fixture inputs.
    alternate = Path("candidate/.git/objects").resolve()
    Path("descendant").mkdir()
    with chdir("descendant"), patch.dict(os.environ, GIT_ALTERNATE_OBJECT_DIRECTORIES=str(alternate)):
        subprocess.run(["git", "init", "-q", "--template=", "candidate"], check=True)
        read("switch", "--detach", "--quiet", reviewed)
        result = subprocess.run(["git", "-C", "candidate", "-c", "rerere.enabled=false", "merge",
                                 "--no-ff", "--no-commit", tip], capture_output=True)
        assert result.returncode == 1
        read("add", "-u")
        stage = read("write-tree").decode().strip()
        assert read("rev-parse", stage + ":" + target).decode().strip() == WORKER["CONFLICT_BLOB"]
        payload = dict(pins=[reviewed, tip], baseline=stage)
        with patch.dict(WORKER["prepare_runner"].__globals__, dependency_vote=lambda _: verified["facts"]):
            assert WORKER["prepare_runner"](payload, stage, lambda: None, lambda *_a, **_kw: None) == proposal


def worker_resume(base: str, tip: str, groups: dict, tree: bytes, proof: dict, proposal: bytes) -> None:
    """Exercise the old pre-call marker on an isolated worker descendant."""
    read = WORKER["git"]
    runner = WORKER["RUNNER"]
    # Reconstruct the pre-port parent when rehearsing an already corrected worker.
    with patch.dict(os.environ, GIT_INDEX_FILE=str(Path("original.index").resolve())):
        read("read-tree", base)
        for name in GUARD["HOST"]["INSTALLERS"]:
            original_id = read("rev-parse", WORKER["REVIEWED_CUSTOM"] + ":" + name).decode().strip()
            read("update-index", "--cacheinfo", "100755", original_id, name)
        original_tree = read("write-tree").decode().strip()
        if original_tree != read("rev-parse", base + "^{tree}").decode().strip():
            base = read("commit-tree", original_tree, "-p", base, "-m", "pre-port").decode().strip()
            proof, verified_proposal = WORKER["runner_proof"](read, base, tip)
            assert verified_proposal == proposal
    previous = tree.decode().strip()
    requires = WORKER["sha256"](b"").hexdigest()
    cursor = dict(level=0, unit=0, attempt=1, reason="interrupted", seen=[], texts=[],
                  requires=requires, rounds=0, outages=0)
    result = dict(kind="recovery", data=cursor, requires=requires)
    evidence = dict(proof, baseline=previous, group=groups[runner], state="verified")
    original = dict(version=2, pins=[base, tip], groups=groups, results={runner: result},
                    dependency=evidence, baseline=previous, preview={})
    data = json.dumps(original).encode()
    control = "docs/merge-review.md"
    blob = subprocess.check_output(["git", "-C", "candidate", "hash-object", "-w", "--stdin"],
                                   input=b"offline worker change\n").decode().strip()
    with patch.dict(os.environ, GIT_INDEX_FILE=str(Path("worker.index").resolve())):
        read("read-tree", base)
        for name in sorted(GUARD["HOST"]["INSTALLERS"]):
            entry, content = GUARD["HOST"]["token_port"](read, name)
            oid = subprocess.check_output(["git", "-C", "candidate", "hash-object", "-w", "--stdin"], input=content)
            assert entry == b"100755 blob " + oid.strip()
            read("update-index", "--cacheinfo", "100755", oid.decode().strip(), name)
        read("update-index", "--cacheinfo", "100644", blob, control)
        current = read("commit-tree", read("write-tree").decode().strip(), "-p", base, "-m", "worker").decode().strip()
    alternate = Path("candidate/.git/objects").resolve()
    Path("ports").mkdir()
    with chdir("ports"), patch.dict(os.environ, GIT_ALTERNATE_OBJECT_DIRECTORIES=str(alternate)):
        subprocess.run(["git", "init", "-q", "--template=", "candidate"], check=True)
        read("switch", "--detach", "--quiet", current)
        merged = subprocess.run(["git", "-C", "candidate", "-c", "rerere.enabled=false", "merge",
                                 "--no-ff", "--no-commit", tip], capture_output=True)
        assert merged.returncode == 1
        read("add", "-u")
        actual = read("write-tree").decode().strip()
        assert read("ls-tree", actual, "--", "install.sh", "update.sh") == read(
            "ls-tree", previous, "--", "install.sh", "update.sh")
    with patch.dict(os.environ, GIT_INDEX_FILE=str(Path("worker.index").resolve())):
        pause = Path("worker.pause").resolve()
        CHECKPOINT["save"](pause, base, tip, "conflicts", data)
        untouched = pause.read_bytes()
        with chdir("candidate"):
            for mode in ("auto-restart", "--restart"):
                output = StringIO()
                with redirect_stdout(output):
                    CHECKPOINT["load"](pause, "restart", current, mode)
                assert output.getvalue().strip() == f"{base} {tip} carry"
                assert pause.read_bytes() == untouched
        read("read-tree", previous)
        read("update-index", "--cacheinfo", "100644", blob, control)
        baseline = read("write-tree").decode().strip()
        assert baseline == actual
        expected = dict(version=2, pins=[current, tip], baseline=baseline, groups=groups, results={}, preview={})
        migrated = WORKER["resume_runner"](data, expected, set(), base)
        assert migrated["results"] == {runner: result}
        assert migrated["dependency"]["pins"] == [current, tip]
        assert migrated["dependency"]["baseline"] == baseline
        assert migrated["dependency"]["state"] == "verified"
        for bad in (dict(original, baseline="0" * 40), dict(original, dependency=dict(evidence, state="blocked")),
                    dict(original, dependency=dict(evidence, proposal="0" * 64)),
                    dict(original, results={runner: dict(result, kind="declined", data=["dependency", 5])})):
            try:
                WORKER["resume_runner"](json.dumps(bad).encode(), dict(expected, results={}), {"dependency"}, base)
            except WORKER["ConflictStop"]:
                pass
            else:
                raise AssertionError("Stale or refused investigation carried forward")

        def unexpected(*_args, **_kwargs):
            raise AssertionError("Repeated investigation")

        with patch.dict(WORKER["prepare_runner"].__globals__, dependency_vote=unexpected):
            assert WORKER["prepare_runner"](migrated, baseline, unexpected, lambda *_a, **_k: None) == proposal
        state = migrated["results"][runner]["data"]
        WORKER["validate_cursor"](state, WORKER["plan"](groups[runner][:-1]), requires)
        assert state["attempt"] == state["calls"] == 1 and state["reason"] == ""
    assert read("write-tree") == tree
    print("Revalidated legacy runner attempt and investigation across worker and exact installer edits.")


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
    investigations = []

    def vote(observations: dict) -> dict:
        assert observations == proof["observations"]
        investigations.append(True)
        assert len(investigations) == 1
        return proof["facts"]

    # Never let an offline rehearsal reach the installed CLI, including
    # the independent legacy and malformed-header scenarios below.
    resolve.__globals__["dependency_vote"] = vote
    proof, proposal = WORKER["runner_proof"](WORKER["git"], base, tip)
    assert set(proof["facts"]) == set(WORKER["OPTIONS"])
    assert proposal.count(b"fakeIsolatedBridgeOptions()") == 3
    assert b"CancelExec(" in proposal and b"ErrNotFound" in proposal
    assert b"os/exec" in proposal and b"exec.LookPath" in proposal and b"yaml.v3" in proposal
    assert b"assertRunnerSocket" not in proposal and b"TestHeldComposeRendering" in proposal
    assert b"Landlock" in proposal and b"BUDGET_USD" in proposal and b"network_mode" in proposal
    legacy_refusal(groups, tree, tip, proof)
    reviewed_descendant(base, tip, proposal)
    worker_resume(base, tip, groups, tree, proof, proposal)

    def no_call(*_args, **_kwargs):
        raise AssertionError("Unexpected repeat investigation, replay or approval")

    # A denial, wrong but well-formed vote or interruption is binding. Stale
    # evidence must not select the deterministic transformation on recovery.
    for decision in (None, dict(proof["facts"], network="accept-any-bridge"), KeyboardInterrupt):
        records = []
        payload = dict(pins=[base, tip], baseline=tree.decode().strip())

        def save_attempt() -> None:
            records.append(json.loads(json.dumps(payload)))

        def negative(_inputs):
            if decision is KeyboardInterrupt:
                raise KeyboardInterrupt
            return decision

        with patch.dict(resolve.__globals__, dependency_vote=negative):
            try:
                WORKER["prepare_runner"](payload, payload["baseline"], save_attempt, no_call)
            except (WORKER["ConflictStop"], KeyboardInterrupt):
                pass
            else:
                raise AssertionError("Non-affirmative dependency analysis accepted")
        assert records[0]["dependency"]["state"] == "pending"
        assert records[-1]["dependency"]["state"] == ("pending" if decision is KeyboardInterrupt else "blocked")
        stale = dict(records[0], dependency=dict(records[0]["dependency"], state="verified", proposal="0" * 64))
        with patch.dict(resolve.__globals__, dependency_vote=no_call):
            for document in [*records, stale]:
                try:
                    WORKER["prepare_runner"](document, payload["baseline"], no_call, no_call)
                except WORKER["ConflictStop"]:
                    pass
                else:
                    raise AssertionError("Interrupted, stale or declined dependency was retried")
        assert WORKER["git"]("write-tree") == tree

    def record(event: str, **fields) -> None:
        if fields.get("value") == "assembled-part" and len(attempts) == 3:
            raise KeyboardInterrupt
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
                    assert scope == groups[group][:-1]
                    return malformed(scope)
                assert retry in ("invalid-patch", "patch-format", "patch-check")
                return malformed(scope)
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
    with patch.dict(resolve.__globals__, request=escaped, dependency_vote=lambda _: proof["facts"]):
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
    with patch.dict(resolve.__globals__, request=mixed, dependency_vote=lambda _: proof["facts"]):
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
        assert investigations == [True] and (Path("candidate") / WORKER["TEST"]).read_bytes() == proposal
        assert attempts[3][1] == 1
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
        assert investigations == [True]
        # Recreate a pre-upgrade scoped refusal using eight real validated files.
        # A new worker must not narrow it, vote on it, or request a new resolution.
        with redirect_stdout(StringIO()):
            CHECKPOINT["load"](checkpoint, "load")
        state = CHECKPOINT["GROUP_PROGRESS"]
        legacy = json.loads(state.read_bytes())
        legacy.pop("dependency")
        legacy["results"] = {name: item for name, item in legacy["results"].items()
                             if name != "helm" and not name.startswith("compose-")}
        legacy["results"][WORKER["RUNNER"]].update(kind="declined", data=["dependency", 5])
        assert len(legacy["results"]) == 9
        state.write_bytes(json.dumps(legacy).encode())
        WORKER["git"]("restore", "--source=" + tree.decode().strip(), "--staged", "--worktree",
                      "--", *[p for scope in groups.values() for p in scope])
        with patch.dict(resolve.__globals__, request=no_call, dependency_vote=no_call):
            try:
                run(True)
            except WORKER["ConflictStop"] as error:
                assert "manual review" in str(error)
            else:
                raise AssertionError("Saved scoped dependency refusal was bypassed")
        assert len(scans) == 2 * len(groups) + 8
        assert (Path("candidate") / WORKER["TEST"]).read_bytes() == WORKER["git"]("cat-file", "blob", WORKER["CONFLICT_BLOB"])
        WORKER["git"]("restore", "--source=" + final.decode().strip(), "--staged", "--worktree",
                      "--", *[p for scope in groups.values() for p in scope])
        assert WORKER["git"]("write-tree") == final
    counts = CHECKPOINT["read_preview"]()
    assert counts["compose"] == 2 and counts["protected"] > 0 and counts["diagnostics"] >= 200
    print("Preliminary Compose, protected, Git and possible CRLF counts:",
          counts["compose"], counts["protected"], counts["diagnostics"], counts["crlf"])
    print("Offline replay validated 21 conflict inputs,", len(groups), "groups,", len(attempts),
          "simulated requests and", len(scans), "simulated scan calls.")
    GUARD["prepare_candidate"](base)


def exact_installer_ports(read, host: dict) -> None:
    """Check the checkout and inert .env records. Never source or execute a candidate."""
    import re

    expressions = set()
    for script in host["INSTALLERS"]:
        entry, script_bytes = host["token_port"](read, script)
        trusted = HERE.parent / script
        assert trusted.is_file() and not trusted.is_symlink() and trusted.stat().st_mode & 0o111
        assert trusted.read_bytes() == script_bytes and entry.startswith(b"100755 blob ")
        marker = b"ensure_runner_token(){\n"
        first = script_bytes.index(marker)
        body = script_bytes[first:script_bytes.index(b"\n}\n", first)]
        expression = body.split(b'if grep -Eq "', 1)[1].split(b'" .env; then', 1)[0]
        expressions.add(expression)
        key = b"ARTEX_RUNNER_TOKEN="
        for value, regenerate in ((b"$(ignored)", True), (b"'placeholder-${ignored}'", True),
                                  (b"literal", False), (b"literal#$(comment)", False)):
            assert bool(re.search(expression, key + value)) is regenerate
    assert len(expressions) == 1
    print("Compared both executable installer blobs and synthetic token patterns as data.")


def preserve(base: str, tip: str, test_mode: str) -> None:
    """Exercise real index preservation with simulated isolated Compose replies."""
    read, host, policy = GUARD["git"], GUARD["HOST"], GUARD["POLICY"]
    exact_installer_ports(read, host)
    before = read("write-tree").decode().strip()
    initial = GUARD["protected_paths"](base, before)
    ported = all(read("ls-tree", base, "--", name).partition(b"\t")[0] == host["token_port"](read, name)[0]
                 for name in host["INSTALLERS"])
    # Both staged installer conflicts already contain the upstream port.
    assert len(initial) == 68 and sum(map(host["fixed_control"], initial)) == 24
    # Rehearse the original worker identity without executing the old revision.
    # Committed descendants always exercise the actual checked-out worker.
    baselines = {
        "3db71bdb6498c76fb61a298ad8b583637ef15424": "dd5113fe9b8f18314c2851895b43cc936c82d8b2",
        "bcc01f0dcf644637b49b2adfbeddfed1c09f07f4": "33af7ff51545f8840dd30f080189e11e37f6d032",
        "98872eb08cfbb12999007acb0530c908b8b68f67": "68a47c1d5bc06477e1d85c02293143b7b9494e11",
        WORKER["REVIEWED_CUSTOM"]: "bc4808f2749bd564ed167de6ee8b1e8aead3cd18",
        "c77c56acff20ac1e9aa4d6c9d8dc849d7355dea2": "cd2d6e4ce7407fbb53f011b5feb766bf1e1c1fb4",
    }
    if base in baselines:
        assert read("rev-parse", base + "^{tree}").decode().strip() == baselines[base]
        root = Path("baseline-worker").resolve()
        for name in host["CONTROLS"]:
            copy = root / name
            copy.parent.mkdir(exist_ok=True, parents=True)
            copy.write_bytes(read("cat-file", "blob", base + ":" + name))
            copy.chmod(0o755 if read("ls-tree", base, "--", name).startswith(b"100755 ") else 0o644)
        host["trusted_custom"].__globals__["__file__"] = str(root / "scripts/merge_host.py")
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
    preserve = host["preserve_controls"]

    def apply() -> None:
        preserve(read, base, tip, GUARD["protected_paths"], GUARD["record"])

    for name in ("install.sh", "scripts/verify.sh", "deploy/helm/artex/values.yaml",
                 ".github/workflows/ci.yml", "scripts/compose_policy.py"):
        path = Path("candidate", name)
        path.write_bytes(path.read_bytes() + b"\n# altered\n")
        read("add", "--", name)
        changed = read("write-tree")
        apply()
        assert read("write-tree") == changed
        read("restore", "--source=" + post.decode().strip(), "--staged", "--worktree", "--", name)
    assert read("write-tree") == post
    # An executable-bit difference is outside the evidence.
    read("update-index", "--chmod=+x", "--", ".github/workflows/ci.yml")
    mode_drift = read("write-tree")
    apply()
    assert read("write-tree") == mode_drift
    read("update-index", "--chmod=-x", "--", ".github/workflows/ci.yml")
    with patch.dict(preserve.__globals__, MAIN_TREE="0" * 40):
        apply()
        assert read("write-tree") == post
    with patch.dict(preserve.__globals__, REVIEWED_MERGES={}):
        apply()
        assert read("write-tree") == post
    def interrupted(*args: str) -> bytes:
        if "restore" in args:
            raise KeyboardInterrupt
        return read(*args)

    try:
        preserve(interrupted, base, tip, GUARD["protected_paths"], GUARD["record"])
    except KeyboardInterrupt:
        assert read("write-tree") == post
    else:
        raise AssertionError("Missing pre-restore interruption")
    # Exercise an alternate workflow resolution and custom installer choice.
    read("restore", "--source=" + tip, "--staged", "--worktree", "--", ".github/workflows/ci.yml")
    read("restore", "--source=" + base, "--staged", "--worktree", "--", "install.sh")
    apply()
    final = read("write-tree").decode().strip()
    pending = GUARD["protected_paths"](base, final)
    assert len(pending) == (43 if ported else 45)
    assert set(filter(host["fixed_control"], pending)) == (set() if ported else {b"install.sh", b"update.sh"})
    restored = set(filter(host["fixed_control"], initial)) - set(filter(host["fixed_control"], pending))
    assert set(initial) - set(pending) == restored | {host["SOCKET_TEST"].encode()}
    held = ["deploy/helm", ".github/workflows", host["SOCKET_TEST"], *host["CHART_TESTS"]]
    assert read("ls-tree", "-rz", final, "--", *held) == read("ls-tree", "-rz", base, "--", *held)
    for name in host["INSTALLERS"]:
        assert read("cat-file", "blob", final + ":" + name) == host["token_port"](read, name)[1]
    assert read("ls-tree", final, "--", other.name) == read("ls-tree", post.decode().strip(), "--", other.name)
    apply()
    assert read("write-tree").decode().strip() == final
    print("Observed protected Git diffs", len(initial), "->", len(pending),
          "fixed", sum(map(host["fixed_control"], pending)), "manual", 43)
    # Model a separate reviewed custom correction using only disposable Git
    # objects. No script, workflow, test or proposed binary is executed.
    with patch.dict(os.environ, GIT_INDEX_FILE=str(Path("reviewed.index").resolve())):
        read("read-tree", base)
        for name in host["INSTALLERS"]:
            read("update-index", "--cacheinfo", "100755", read("rev-parse", final + ":" + name).decode().strip(), name)
        reviewed = read("commit-tree", read("write-tree").decode().strip(), "-p", base, "-m", "fixture").decode().strip()
        assert host["pinned"](read, reviewed, tip)
        assert not any(map(host["fixed_control"], GUARD["protected_paths"](reviewed, final)))
        read("update-index", "--add", "--cacheinfo", "100644", read("rev-parse", final + ":" + other.name).decode().strip(),
             "docs/offline-note.md")
        notes = read("commit-tree", read("write-tree").decode().strip(), "-p", reviewed, "-m", "notes").decode().strip()
        assert host["pinned"](read, notes, tip)
        for name in ("install.sh", "scripts/compose_policy.py", ".github/workflows/ci.yml"):
            read("read-tree", notes)
            read("update-index", "--cacheinfo", "100644", read("rev-parse", final + ":" + other.name).decode().strip(), name)
            drift = read("commit-tree", read("write-tree").decode().strip(), "-p", notes, "-m", "drift").decode().strip()
            assert not host["pinned"](read, drift, tip)
    read("restore", "--source=" + post.decode().strip(), "--staged", "--worktree", "--", ".github/workflows",
         "deploy/helm", host["SOCKET_TEST"], *host["CHART_TESTS"], *host["INSTALLERS"])
    # Simulate one alternate legal resolver outcome, even when custom is already ported.
    read("restore", "--source=" + (tip if ported else reviewed),
         "--staged", "--worktree", "--", "install.sh")
    assert read("write-tree").decode().strip() != final
    test_input = host["RUNNER_TEST"]
    with patch.dict(os.environ, GIT_INDEX_FILE=str(Path("runner.index").resolve())):
        read("read-tree", reviewed)
        read("update-index", "--cacheinfo", "100644", read("rev-parse", final + ":" + other.name).decode().strip(),
             test_input)
        corrected = read("commit-tree", read("write-tree").decode().strip(), "-p", reviewed,
                         "-m", "different test fixture").decode().strip()
    # An allowed parent test change is insufficient when its correction
    # is missing from the proposed tree.
    assert host["pinned"](read, corrected, tip)
    unresolved = read("write-tree")
    preserve(read, corrected, tip, GUARD["protected_paths"], GUARD["record"])
    assert read("write-tree") == unresolved
    with patch.dict(os.environ, GIT_INDEX_FILE=str(Path("combined.index").resolve())):
        read("read-tree", reviewed)
        seed, _ = WORKER["cancellation_seed"](read("cat-file", "blob", WORKER["REVIEWED_CUSTOM"] + ":" + test_input),
                                              read("cat-file", "blob", tip + ":" + test_input))

        def stage_test(data: bytes) -> None:
            oid = subprocess.check_output(["git", "-C", "candidate", "hash-object", "-w", "--stdin"], input=data)
            read("update-index", "--cacheinfo", "100644", oid.decode().strip(), test_input)

        def commit_seed(data: bytes) -> str:
            stage_test(data)
            return read("commit-tree", read("write-tree").decode().strip(), "-p", reviewed,
                        "-m", "runner fixture").decode().strip()

        seeded = commit_seed(seed)
        unrelated = commit_seed(seed + b"// drift\n")
        proof, expected = WORKER["runner_proof"](read, seeded, tip)
        assert proof["corrected"] and read("cat-file", "blob", final + ":" + test_input) == expected
        assert b"Volumes     []yaml.Node" in expected and b"node.Kind != yaml.MappingNode" in expected
        assert b"cmd.Output()" in expected and b"CombinedOutput" not in expected
        renderer = expected[expected.index(b"func renderComposeFiles"):expected.index(b"func TestHeldComposeRendering")]
        assert b"os.Environ()" not in renderer and b"cmd.Env = env" in renderer
        assert b'"--env-file", os.DevNull' in renderer and b'"config", "--format", "json"' in renderer
        assert b'cmd.Output()' in renderer and b"json.Unmarshal(out, &cfg)" in renderer
        assert b"t.Fatalf" not in renderer and b"t.Fatal(err)" not in renderer
        assert b"unexpected mount" in expected and b"[]struct{ Source, Target string }" not in expected
        assert b"cmd.Env = env" in expected and b"config" in expected
        for file in ("docker-compose.yml", "docker-compose.ghcr.yml"):
            manifest = read("cat-file", "blob", base + ":" + file)
            assert b"- pgdata:/var/lib/postgresql/data" in manifest and b"- type: bind" in manifest
        for parent, data in ((seeded, expected + b"// unrelated\n"), (unrelated, expected), (seeded, seed)):
            read("read-tree", unresolved.decode().strip())
            stage_test(data)
            drift = read("write-tree")
            preserve(read, parent, tip, GUARD["protected_paths"], GUARD["record"])
            assert read("write-tree") == drift
        read("read-tree", unresolved.decode().strip())
        read("update-index", "--chmod=+x", "--", test_input)
        drift = read("write-tree")
        preserve(read, seeded, tip, GUARD["protected_paths"], GUARD["record"])
        assert read("write-tree") == drift
    preserve(read, seeded, tip, GUARD["protected_paths"], GUARD["record"])
    assert read("write-tree").decode().strip() == final
    assert not any(map(host["fixed_control"], GUARD["protected_paths"](seeded, final)))
    print("Exact installer ports and cancellation seed preserved all 22 controls; parent, mode and proposal drift stopped.")
    preserve(read, reviewed, tip, GUARD["protected_paths"], GUARD["record"])
    assert read("write-tree").decode().strip() == final
    head = read("commit-tree", final, "-p", reviewed, "-p", tip, "-m", "review fixture").decode().strip()
    assert read("rev-parse", "HEAD").decode().strip() == base
    read("update-ref", "--no-deref", "HEAD", head, base)
    receipt = GUARD["host_binding"](reviewed, tip, head, final)
    with patch.dict(GUARD["scan"].__globals__, scan_files=lambda *_: 0), redirect_stdout(StringIO()):
        GUARD["scan"](reviewed, "review", tip, receipt)
        GUARD["scan"](reviewed, "final", tip, receipt)
    read("update-ref", "--no-deref", "HEAD", base, head)
    print("Reviewed helper fixture: zero fixed diffs and 43 manual decisions with simulated host confirmation.")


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
    required = next(e for e in reversed(events) if e["event"] == "host-review-required")
    corrected = all(GUARD["git"]("ls-tree", base, "--", n).partition(b"\t")[0] ==
                    GUARD["HOST"]["token_port"](GUARD["git"], n)[0] for n in GUARD["HOST"]["INSTALLERS"])
    assert len(required["details"]) == (43 if corrected else 45)
    manual = [item for item in required["details"] if item["action"] == "manual-diff"]
    assert len(manual) == 43 and all(len(item["objects"]) == 3 and item["consumers"] for item in manual)
    assert all(item["provenance"] in ("exact-incoming", "independent-resolution") for item in manual)
    overlap = next(item for item in manual if item["group"] == "migration-overlap")
    assert any(c.get("reference") == "lost" for c in overlap["consumers"])
    token = next(item for item in manual if item["group"] == "token-fixtures")
    assert any(c.get("reference") == "retained" for c in token["consumers"])
    assert all(item["decision"] == "REQUIRE_REVIEW" for item in required["details"])
    applied = next(e for e in events if e["event"] == "controls-preserved")
    assert sum(applied["counts"].values()) == len(applied["decisions"])
    assert all(item["reason"] != "unverified-host-input" for item in required["details"])
    print("Pinned control evidence", applied["counts"])
    assert set(calls) == {"gitleaks", "shellcheck", "trivy", "osv-scanner", "docker-compose"}
    assert calls.count("docker-compose") == len(GUARD["POLICY"]["FILES"])
    queue = GUARD["review_queue"](events + [dict(event="complete", result="stopped")])
    assert queue["reason"] == "host-review" and len(queue["scanner_findings"]) == 23
    assert sum(len(item.get("locations", [])) for item in queue["decisions"]) == len(required["details"])
    assert len([d for d in queue["decisions"] if d["action"] == "resolve-scanner"]) == 23
    assert all(item.get("next_step") for item in queue["decisions"] if item["action"] == "resolve-scanner")
    for rule in GUARD["HOST"]["DEFENSES"]:
        assert GUARD["HOST"]["defensive_delta"](GUARD["git"], base, tip, required["commit"], rule) is None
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
