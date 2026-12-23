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


class Proof(NamedTuple):
    digest: str
    unchanged_prefix: bool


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


def prove(hits: list[dict], read: Callable[..., bytes], base: str, tip: str,
          primary: dict, extra: dict, restricted: dict) -> dict[int, Proof]:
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
        best = {}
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
            if len(matched) > len(best):
                best = matched
        eligible.update(best)
    return eligible


def stamp(tip: str, hits: list[dict], digests: dict[int, str]) -> str:
    """Bind the complete vote set to one incoming commit and whole files."""
    rows = sorted((hits[i]["location"], digest, hits[i]["rule"], *hits[i]["span"])
                  for i, digest in digests.items())
    return hashlib.sha256(json.dumps([os.environ["MERGE_SCRATCH"], tip, rows]).encode()).hexdigest()


def same_fixtures(tip: str, expected: str, hits: list[dict], primary: dict, restricted: dict) -> bool:
    """Only exact incoming bytes may carry a vote into later scans of this run."""
    if not 1 <= len(hits) <= MAX_VOTES:
        return False
    digests = {}
    files = {}
    for i, hit in enumerate(hits):
        name = hit["location"]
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


def review(hits: list[dict], proven: dict[int, Proof], unique_fields: Callable) -> set[int]:
    """No source, filenames, digests, raw scanner fields or inherited merge environment."""
    if not 1 <= len(proven) <= MAX_VOTES:
        raise ValueError("Invalid vote count")
    nonce = os.urandom(16).hex()
    indices = sorted(proven)
    unresolved = {h["location"] for i, h in enumerate(hits) if i not in proven}
    evidence = [{"id": n, "rule": hits[i]["rule"], "unchanged_prefix": proven[i].unchanged_prefix,
                 "other_unproven_hits_in_file": hits[i]["location"] in unresolved}
                for n, i in enumerate(indices, 1)]
    schema = {
        "type": "object", "additionalProperties": False, "required": ["request", "votes"],
        "properties": {
            "request": {"type": "string", "enum": [nonce]},
            "votes": {"type": "array", "items": {
                "type": "object", "additionalProperties": False, "required": ["id", "decision"],
                "properties": {"id": {"type": "integer"},
                               "decision": {"type": "string", "enum": ["REPEAT", "BLOCK"]}},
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
        "Return the request ID and one vote per ID.\n"
        + json.dumps({"request": nonce, "evidence": evidence})
    )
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
                or vote["decision"] not in ("REPEAT", "BLOCK")):
            raise ValueError("Invalid fixture vote")
        pending.remove(vote["id"])
        if vote["decision"] == "REPEAT":
            accepted.add(indices[vote["id"] - 1])
    if pending:
        raise ValueError("Incomplete fixture votes")
    return accepted
