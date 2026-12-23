"""Prove repeated test fixtures locally before a redacted, read-only Codex vote."""
from collections import Counter
from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from typing import NamedTuple


MAX_FILE = 1024 * 1024
MAX_VOTES = 64

# Evidence pins for a fresh vote. These never enter the permanent approval tables.
SOURCE_TIP = "c3f4b554beed7679a46a202ab5ad573e5c8fdc35"
CHECKPOINT_PATH = "agent/auto_checkpoint_test.go"
CHECKPOINT_ID = hashlib.sha256(CHECKPOINT_PATH.encode()).hexdigest()[:20]
CHECKPOINT_ORIGIN = "3657df562e14e4ff52ddc90b3838e0778dcaae74"
CHECKPOINT_SHA = "d8552f3669651a06633f4f61560beaf11c7340dbb91a8c234f7e83dece91d500"
CHECKPOINT_KEY = ("curl-auth-user", 163, 49, 163, 77)
ENV_PATH = "server/envseal_linux_test.go"
ENV_ORIGIN = "a313d6eb4d6d279fc755cdb57b88c462c732b201"


class Proof(NamedTuple):
    digest: str
    unchanged_prefix: bool
    evidence: str = "repeat"


def file_lines(body: bytes) -> list[bytes]:
    """Use LF boundaries only. Do not equate differently terminated lines."""
    if len(body) > MAX_FILE or b"\0" in body or b"\r" in body:
        return []
    body.decode("utf-8")
    return body.split(b"\n")


def fixture_bytes(name: str) -> bytes | None:
    path = Path("candidate") / name
    if path.resolve() != Path.cwd() / path or not path.is_file():
        return None
    info = path.stat()
    if info.st_mode & 0o111 or info.st_size > MAX_FILE:
        return None
    return path.read_bytes()


def source_blob(read: Callable[..., bytes], rev: str, name: str) -> str | None:
    """Allow only a small, non-executable blob at exactly the approved path."""
    if not re.fullmatch("[0-9a-f]{40}", rev):
        raise ValueError("Invalid revision")
    meta, _, path = read("ls-tree", "-lz", rev, "--", name).partition(b"\t")
    if path != name.encode() + b"\0":
        return None
    mode, kind, oid, size = meta.split()
    if (mode != b"100644" or kind != b"blob" or int(size) > MAX_FILE
            or not re.fullmatch(rb"[0-9a-f]{40}", oid)):
        return None
    return oid.decode("ascii")


def references(read: Callable[..., bytes], base: str, tip: str, name: str,
               versions: dict) -> list[tuple[bytes, dict]]:
    """Find already approved bytes in bounded local history, without a checkout."""
    history = read("log", "-16", "--no-renames", "--format=%H", tip, "--", name)
    found = []
    seen = set()
    for revision in [base, *history.decode("ascii").splitlines()]:
        oid = source_blob(read, revision, name)
        if not oid or oid in seen:
            continue
        seen.add(oid)
        body = read("cat-file", "blob", oid)
        digest = hashlib.sha256(body).hexdigest()
        if digest in versions:
            found.append((body, versions[digest]))
    return found


def shifted_rows(current: list[bytes], prior: list[bytes], keys: dict,
                 approved: dict, first_change: int) -> set[int]:
    """Accept evidence of a line shift only when one insertion explains the entire diff."""
    delta = len(current) - len(prior)
    offset = first_change - 1
    if (delta <= 0 or not prior or prior[-1] or current[-1]
            or current[offset + delta:] != prior[offset:]):
        return set()
    found = set()
    counts = Counter(keys.values())
    for i, key in keys.items():
        if len(key) != 5 or counts[key] != 1:
            continue
        rule, line, start, last, end = key
        old = line - delta
        if not (first_change <= old < len(prior) and last == line < len(current)
                and approved.get((rule, old, start, old, end)) == 1):
            continue
        row = prior[old - 1]
        if (1 <= start <= len(row) and start <= end <= len(row) + 1
                and current[line - 1] == row and current.count(row) == 1):
            found.add(i)
    return found


def redaction_pair(current: list[bytes], prior: list[bytes], keys: dict) -> set[int]:
    """Recognize two complementary assertions in an append-only Go redaction test."""
    if not prior or prior[-1] or current[:len(prior)-1] != prior[:-1]:
        return set()
    sample = b"abcdef" + b"123456"
    field = b"token" + b": "
    cases = (
        (b"TestRedactSignalTextColonSeparatedSecrets",
         b'\t\t"' + field + sample + b'":   "' + sample + b'",', 5, 24,
         (b"if got := redactSignalText(in); strings.Contains(got, secret) {",)),
        (b"TestRedactSignalTextFieldBoundaries",
         b'\t\t{in: `' + field + b'"' + sample + b'"`, want: "token=[REDACTED]"},', 10, 30,
         (b"got := redactSignalText(tc.in)", b"if got != tc.want {")),
    )
    result = set()
    for function, row, start, end, assertion in cases:
        header = b"func " + function + b"(t *testing.T) {"
        if current.count(header) != 1 or current.count(row) != 1:
            return set()
        first, pos = current.index(header), current.index(row)
        if not len(prior) - 1 <= first < pos < len(current) - 1:
            return set()
        try:
            last = current.index(b"}", first + 1)
        except ValueError:
            return set()
        tail = {line.strip() for line in current[pos+1:last]}
        if not all(line in tail for line in assertion):
            return set()
        match = ("generic-api-key", pos + 1, start, pos + 1, end)
        ids = [i for i, key in keys.items() if key[1:2] == (pos + 1,)]
        if len(ids) != 1 or keys[ids[0]] != match:
            return set()
        result.add(ids[0])
    return result


def prove(hits: list[dict], read: Callable[..., bytes], base: str, tip: str,
          primary: dict, extra: dict, restricted: dict, discovered: dict | None = None) -> dict[int, Proof]:
    """Require one previously approved version per path and one exact hit per key."""
    eligible = {}
    forbidden = {path for _, path, _ in restricted}
    for name in sorted({h["location"] for h in hits} & primary.keys()):
        if name in forbidden or not name.endswith("_test.go"):
            continue
        body = fixture_bytes(name)
        if body is None:
            continue
        oid = source_blob(read, tip, name)
        if not oid or read("cat-file", "blob", oid) != body:
            continue
        digest, entries = primary[name]
        versions = {digest: entries}
        versions.update({sha: keys for (p, sha), keys in extra.items() if p == name})
        actual = hashlib.sha256(body).hexdigest()
        # Never top up exhausted allowances on an already registered version.
        if actual in versions:
            continue
        current = file_lines(body)
        keys = {i: (h["rule"], *h["span"]) for i, h in enumerate(hits) if h["location"] == name}
        counts = Counter(keys.values())
        best, additional = {}, {}
        for old, approved in references(read, base, tip, name, versions):
            prior = file_lines(old)
            first_change = next((n for n, pair in enumerate(zip(current, prior), 1)
                                 if pair[0] != pair[1]), min(len(current), len(prior)) + 1)
            matched = {}
            for i, key in keys.items():
                if counts[key] != 1 or approved.get(key) != 1:
                    continue
                _, line, start, last, end = key
                # Gitleaks can count both columns from the preceding LF. Require
                # complete LF-terminated lines and the exact reviewed coordinates.
                if not 1 <= line == last < min(len(current), len(prior)):
                    continue
                text = current[line - 1]
                if (1 <= start <= len(text) and start <= end <= len(text) + 1
                        and text == prior[line - 1]):
                    matched[i] = Proof(actual, line < first_change)
            new = {}
            if discovered is not None and current and prior:
                for i in redaction_pair(current, prior, keys):
                    new[i] = Proof(actual, False, "paired-redaction")
                for i in shifted_rows(current, prior, keys, approved, first_change):
                    new[i] = Proof(actual, False, "shifted-line")
            if (len(matched), len(new)) > (len(best), len(additional)):
                best, additional = matched, new
        eligible.update(best)
        if discovered is not None:
            discovered.update(additional)
    return eligible


def exact_report(leaks: list[dict], path: str, key: tuple) -> bool:
    rows = [row for row in leaks if row["File"] == "candidate/" + path]
    fields = ("RuleID", "StartLine", "StartColumn", "EndLine", "EndColumn")
    if len(rows) != 1:
        return False
    actual = tuple(rows[0].get(k) for k in fields)
    return actual == key and all(type(n) is int for n in actual[1:])


def source_evidence(hits: list[dict], leaks: list[dict], read: Callable[..., bytes],
                    tip: str, restricted: dict) -> dict[int, Proof]:
    """Verify the two reviewed sources without inferring identity from a short fingerprint."""
    if tip != SOURCE_TIP:
        return {}
    evidence = {}
    for i, hit in enumerate(hits):
        location = hit["location"]
        if location not in (CHECKPOINT_ID, ENV_PATH):
            continue
        if sum(h["location"] == location for h in hits) != 1:
            continue
        path, origin = ((CHECKPOINT_PATH, CHECKPOINT_ORIGIN) if location == CHECKPOINT_ID
                        else (ENV_PATH, ENV_ORIGIN))
        key = (hit["rule"], *hit["span"])
        if not exact_report(leaks, path, key):
            continue
        body = fixture_bytes(path)
        if not body:
            continue
        digest = hashlib.sha256(body).hexdigest()
        if path == CHECKPOINT_PATH:
            if digest != CHECKPOINT_SHA or key != CHECKPOINT_KEY:
                continue
            category = "checkpoint-sentinel"
        else:
            if restricted.get((origin, path, digest)) != {key: 1}:
                continue
            category = "incoming-only"
        oid = source_blob(read, tip, path)
        if (oid and source_blob(read, origin, path) == oid
                and read("merge-base", origin, tip).strip() == origin.encode()
                and read("cat-file", "blob", oid) == body):
            evidence[i] = Proof(digest, True, category)
    return evidence


def stamp(tip: str, hits: list[dict], digests: dict[int, str]) -> str:
    """Bind the complete vote set to one incoming commit and whole files."""
    rows = sorted((hits[i]["location"], digest, hits[i]["rule"], *hits[i]["span"])
                  for i, digest in digests.items())
    return hashlib.sha256(json.dumps([os.environ["MERGE_SCRATCH"], tip, rows]).encode()).hexdigest()


def same_fixtures(tip: str, expected: str, hits: list[dict], primary: dict, restricted: dict,
                  leaks: list[dict] | None = None) -> bool:
    """Only exact incoming bytes may carry a vote into later scans of this run."""
    if not 1 <= len(hits) <= MAX_VOTES:
        return False
    digests = {}
    files = {}
    for i, hit in enumerate(hits):
        name = hit["location"]
        if name == CHECKPOINT_ID and tip == SOURCE_TIP:
            if (not exact_report(leaks or [], CHECKPOINT_PATH, CHECKPOINT_KEY)
                    or (hit["rule"], *hit["span"]) != CHECKPOINT_KEY):
                return False
            body = fixture_bytes(CHECKPOINT_PATH)
            if not body or hashlib.sha256(body).hexdigest() != CHECKPOINT_SHA:
                return False
            digests[i] = CHECKPOINT_SHA
            continue
        if (name not in primary or not name.endswith("_test.go")
                or any(p == name for _, p, _ in restricted)):
            return False
        if name not in files:
            body = fixture_bytes(name)
            if body is None:
                return False
            files[name] = hashlib.sha256(body).hexdigest()
        digests[i] = files[name]
    return stamp(tip, hits, digests) == expected


def review(hits: list[dict], proven: dict[int, Proof], unique_fields: Callable,
           *, investigation: dict[int, str] | None = None, sources: bool = False) -> set[int]:
    """No source, filenames, digests, raw scanner fields or inherited merge environment."""
    indices = sorted(proven if investigation is None else investigation)
    if not 1 <= len(indices) <= MAX_VOTES:
        raise ValueError("Invalid vote count")
    nonce = os.urandom(16).hex()
    decision = "REPEAT" if investigation is None else "SYNTHETIC"
    if sources:
        decision = "CONFIRM"
    unresolved = {h["location"] for i, h in enumerate(hits) if i not in proven}
    evidence = []
    for n, i in enumerate(indices, 1):
        item = {"id": n, "rule": hits[i]["rule"]}
        if investigation is None:
            item.update(unchanged_prefix=proven[i].unchanged_prefix,
                        other_unproven_hits_in_file=hits[i]["location"] in unresolved)
        else:
            item.update(evidence=investigation[i])
        evidence.append(item)
    schema = {
        "type": "object", "additionalProperties": False, "required": ["request", "votes"],
        "properties": {
            "request": {"type": "string", "enum": [nonce]},
            "votes": {"type": "array", "items": {
                "type": "object", "additionalProperties": False, "required": ["id", "decision"],
                "properties": {"id": {"type": "integer"},
                               "decision": {"type": "string", "enum": [decision, "BLOCK"]}},
            }},
        },
    }
    prompt = (
        "Review redacted Gitleaks fixture evidence. Use no tools. For each ID the local guard "
        "verified the same known Go test path, identical complete matched line bytes, same rule "
        "and coordinates, and exactly one occurrence against an approved whole-file SHA-256. "
        "unchanged_prefix means all bytes through the match line also agree. Other bytes may "
        "differ and require separate checks. Other unproven hits always block independently. "
        "No commit-only exceptions are eligible. Vote REPEAT if this evidence supports rechecking that exact fixture for "
        "this run only. Vote BLOCK if uncertain. You cannot approve any other match or the merge. "
    )
    if investigation is not None:
        prompt = (
            "Investigate redacted Gitleaks findings. Use no tools. The local guard verifies "
            "paired-redaction only for two distinct matching assertions with the same fixed "
            "sequential alphabet and number sample in an append-only change to a previously "
            "verified Go test file. One expects removal and one checks the exact redaction. "
            "For shifted-line the complete approved test file is unchanged except for one "
            "insertion above a unique identical sample with matching rule, columns and count. "
            "Vote SYNTHETIC only for these proofs if sufficient for a run-only rescan. "
            "Vote BLOCK for all other findings, commit restrictions or uncertainty. "
        )
    if sources:
        prompt = (
            "Review pinned redacted source evidence without tools. The guard independently verified "
            "the exact incoming commit, ancestor, unchanged regular blob, reviewed SHA-256, path, "
            "rule, coordinates and single occurrence. checkpoint-sentinel is a simulated activity "
            "record using a reserved test domain, a dummy marker and a non-disclosure assertion. "
            "incoming-only is an identical previously reviewed test literal in a helper that could "
            "log inherited values. It is eligible ONLY for the incoming snapshot scan. Never allow "
            "that helper in a candidate. Vote CONFIRM only for sufficient evidence within these "
            "limits for one run. Vote BLOCK if uncertain. No vote authorizes a merge. "
        )
    prompt += "Return the request ID and one vote per ID.\n" + json.dumps({"request": nonce, "evidence": evidence})
    with tempfile.TemporaryDirectory(prefix="artex-fixture-vote-") as tmp:
        folder = Path(tmp)
        (folder / "schema.json").write_text(json.dumps(schema))
        env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "CODEX_HOME", "LANG") if k in os.environ}
        subprocess.run(
            ["codex", "exec", "--ephemeral", "--ignore-user-config", "--skip-git-repo-check",
             "--sandbox", "read-only", "-c", "features.shell_tool=false", "-c", "features.multi_agent=false",
             "-c", 'web_search="disabled"', "-c", "project_doc_max_bytes=0",
             "--output-schema", "schema.json", "--output-last-message", "vote.json", "-"],
            cwd=folder, env=env, input=prompt.encode(), stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=180, check=True)
        reply = folder / "vote.json"
        if not stat.S_ISREG(reply.lstat().st_mode) or reply.stat().st_size > 16384:
            raise ValueError("Invalid reply file")
        result = json.loads(reply.read_bytes(), object_pairs_hook=unique_fields)
    if (not isinstance(result, dict) or set(result) != {"request", "votes"}
            or result["request"] != nonce or not isinstance(result["votes"], list)):
        raise ValueError("Invalid vote response")
    pending = set(range(1, len(indices) + 1))
    accepted = set()
    for vote in result["votes"]:
        if (not isinstance(vote, dict) or set(vote) != {"id", "decision"}
                or type(vote["id"]) is not int or vote["id"] not in pending
                or vote["decision"] not in (decision, "BLOCK")):
            raise ValueError("Invalid fixture vote")
        pending.remove(vote["id"])
        if vote["decision"] == decision:
            accepted.add(indices[vote["id"] - 1])
    if pending:
        raise ValueError("Incomplete fixture votes")
    return accepted
