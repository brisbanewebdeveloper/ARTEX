#!/usr/bin/env bash
# Local fixtures by default. --compose-pinned uses only isolated static rendering.
set -euo pipefail
trap 'printf "Merge test failed at line %s\n" "$LINENO" >&2' ERR
cd "$(dirname "$0")/.."
if [[ ${1:-} == --offline-pinned || ${1:-} == --compose-pinned ]]; then
  [[ $# == 3 && $2 =~ ^[0-9a-f]{40}$ && $3 =~ ^[0-9a-f]{40}$ ]] ||
    { echo 'Usage: bash scripts/test-merge.sh --offline-pinned|--compose-pinned CUSTOM_COMMIT MAIN_COMMIT' >&2; exit 2; }
  umask 077
  root=$PWD base=$2 tip=$3 mode=merge
  guard=$root/scripts/test-merge-pinned.py
  source "$root/scripts/merge_review.sh"
  scratch=$(mktemp -d)
  trap 'rm -rf -- "$scratch"' EXIT
  export MERGE_LOG="$scratch/events" MERGE_CHECKPOINT="$scratch/private.pause"
  export MERGE_SCRATCH="$scratch" GIT_ALLOW_PROTOCOL=file GIT_NO_LAZY_FETCH=1
  name=Fixture email=fixture@example.invalid
  isolate_candidate_git
  cd "$scratch"
  git init -q --template= candidate
  git -C candidate fetch --quiet --no-tags --no-recurse-submodules "$root" "$base" "$tip"
  git -C candidate switch --quiet --detach "$base"
  if git -C candidate -c rerere.enabled=false merge --no-ff --no-commit "$tip" >merge.log 2>&1; then
    echo 'Pinned fixture requires genuine conflicts.' >&2
    exit 1
  fi
  python3 -IB "$guard" inventory "$base"
  (cd candidate && resolve_conflicts '')
  python3 -IB "$guard" preserve "$base" "$tip" "$1"
  (cd candidate && check_candidate)
  git -C candidate commit -qm fixture
  if [[ $1 == --offline-pinned ]]; then
    python3 -IB "$guard" downstream "$base" "$tip"
  fi
  exit 0
fi
if [[ ${1:-} == --pinned ]]; then
  [[ $# == 3 && $2 =~ ^[0-9a-f]{40}$ && $3 =~ ^[0-9a-f]{40}$ ]] ||
    { echo 'Usage: bash scripts/test-merge.sh --pinned CUSTOM_COMMIT MAIN_COMMIT' >&2; exit 2; }
  unset OPENAI_API_KEY OPENAI_SECRET CODEX_API_KEY
  if ! codex login status 2>&1 | grep -Fxq 'Logged in using ChatGPT'; then
    echo 'The pinned fixture review requires a ChatGPT-authenticated Codex CLI.' >&2
    exit 1
  fi
  umask 077
  root=$PWD base=$2 tip=$3 mode=dry
  guard=$root/scripts/merge_guard.py
  # shellcheck source=scripts/merge_review.sh
  source "$root/scripts/merge_review.sh"
  scratch=$(mktemp -d)
  trap 'rm -rf -- "$scratch"' EXIT
  MERGE_LOG=$(mktemp /tmp/artex-pinned-review.XXXXXXXX)
  export MERGE_LOG
  export MERGE_SCRATCH=$scratch MERGE_OFFLINE_CACHE=1 GIT_ALLOW_PROTOCOL=file GIT_NO_LAZY_FETCH=1
  name=Rehearsal email=rehearsal@example.invalid
  isolate_candidate_git
  printf 'Pinned rehearsal %s %s\n' "$base" "$tip"
  echo 'Real isolated Gitleaks and Codex fixture review. Simulated conflict refusals.'
  printf 'Redacted evidence %s\n' "$MERGE_LOG"
  cd "$scratch"
  git clone --quiet --no-local --no-checkout --template= -- "$root" candidate
  git -C candidate update-ref refs/heads/custom "$base"
  git -C candidate update-ref refs/heads/main "$tip"
  [[ $(git -C candidate rev-parse --verify 'refs/heads/custom^{commit}') == "$base" &&
     $(git -C candidate rev-parse --verify 'refs/heads/main^{commit}') == "$tip" ]]
  python3 -I "$guard" incoming-sources "$tip" "$base" > fixture-receipt
  git -C candidate switch --quiet --detach "$base"
  if git -C candidate -c rerere.enabled=false merge --no-ff --no-commit "$tip" >git-merge.log 2>&1; then
    python3 -I "$guard" secrets
    echo 'No conflicts in the pinned rehearsal.'
    exit 0
  fi
  python3 -I "$guard" conflicts "$base"
  mkdir mock
  cat > mock/codex <<'MOCK'
#!/usr/bin/env bash
set -eu
while [[ $1 != --output-last-message ]]; do shift; done
cat >/dev/null
printf '%s\n' 'BLOCK incomplete 1' > "$2"
MOCK
  chmod 700 mock/codex
  export PATH="$scratch/mock:$PATH"
  trap - ERR
  set +e
  (set -e; cd candidate; resolve_conflicts '')
  code=$?
  set -e
  if [[ $code == 1 ]] && grep -q '"event": "conflict-decision", "value": "declined"' "$MERGE_LOG" &&
     grep -q '"event": "check-failed", "stage": "resolve-groups", "error": "Conflict groups require manual review' "$MERGE_LOG"; then
    printf 'Pinned resolver stopped for simulated refusals (resolver exit %s).\n' "$code"
    exit 0
  fi
  echo 'Pinned rehearsal did not reach the expected resolver refusal.' >&2
  exit 1
fi
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=test@example.invalid
python3 -I scripts/test-merge-secrets.py
python3 -IB scripts/test-merge-crlf.py
python3 -IB scripts/test-merge-recovery.py
python3 -IB scripts/test-merge-host.py
python3 -IB scripts/test-merge-dependencies.py
cp merge.sh scripts/merge_guard.py scripts/merge_conflicts.py scripts/merge_fixtures.py \
  scripts/merge_checkpoint.py scripts/merge_host.py scripts/scanner_support.py scripts/compose_policy.py \
  scripts/check-host-mounts.py "$temp"
mkdir "$temp/scripts"
cp scripts/merge_review.sh "$temp/scripts/"
# These shell fixtures simulate scanner exits and reports. Only replace the
# sandbox in the disposable copy. test-scanner-isolation.py tests real bwrap.
sed -i '/^def _launch_isolated(/a\    return subprocess.run(command, capture_output=True)' "$temp/merge_guard.py"
# Register one synthetic, previously reviewed version only in this test copy.
prior_digest=$(printf 'sample\n' | sha256sum | cut -d' ' -f1)
sed -i "/^REVIEWED_MATCHES = {/a\    \"example_test.go\": (\"$prior_digest\", {(\"generic-api-key\", 1, 1, 1, 6): 1})," "$temp/merge_guard.py"
cd "$temp"
(
  source ./merge.sh
  git init -qb custom fixture
  cd fixture
  echo first >file
  git add file
  git commit -qm first
  git branch upstream
  echo shared >file
  git commit -qam local
  base=$(git rev-parse HEAD)
  git switch -q upstream
  echo shared >file
  git commit -qam imported
  snapshot=$(git rev-parse HEAD)
  echo incoming >file
  git commit -qam incoming
  tip=$(git rev-parse HEAD)
  git switch -q custom
  if git merge --no-commit "$tip"; then exit 1; fi
  test "$(baseline_source file "$base" "$snapshot")" = "$tip"
  oldbase=$base
  newtip=$tip
  test "$(base=$newtip tip=$oldbase baseline_source file "$snapshot" "$oldbase")" = "$newtip"
  # Two different edits after the matching snapshots require a full review.
  divergent=$(git commit-tree -p "$base" -m changed 'HEAD~1^{tree}')
  if base=$divergent baseline_source file "$oldbase" "$snapshot"; then exit 1; fi
  if baseline_source file "$base" "$tip"; then exit 1; fi
  scratch="$temp"
  export MERGE_LOG="$temp/events"
  sed -e "s/^  local old_custom=.*/  local old_custom=$base/" \
      -e "s/^  local old_main=.*/  local old_main=$snapshot/" ../scripts/merge_review.sh > ../policy
  # shellcheck disable=SC1091
  source ../policy
  resolve_conflicts ''
  test "$(git rev-parse :file)" = "$(git rev-parse "$tip:file")"
  grep -q "$tip" "$MERGE_LOG"
)
export MERGE_OFFLINE_CACHE=1 PATH="$temp:$PATH" TMPDIR="$temp"
export XDG_CACHE_HOME="$temp/cache" TRIVY_CACHE_DIR="$temp/cache/trivy"
python3 -I - <<'CACHE'
from pathlib import Path
from datetime import datetime, timezone
import json, zipfile
for eco in ("Go", "npm", "PyPI"):
    folder = Path("cache/osv-scalibr", eco)
    folder.mkdir(parents=True)
    with zipfile.ZipFile(folder / "all.zip", "w") as archive:
        archive.writestr("fixture", "ok")
p = Path("cache/trivy/policy")
(p / "content").mkdir(parents=True)
(p / "content/test.rego").touch()
(p / "metadata.json").write_text(json.dumps({"DownloadedAt":datetime.now(timezone.utc).isoformat()}))
CACHE
cat > scanner <<'MOCK'
#!/bin/bash
set -eu
case "$(basename "$0")" in
  gitleaks)
    while [[ $1 != --report-path ]]; do shift; done
    [[ $2 == - ]]
    if [[ $RESULT == fixture* ]]; then
      echo scan >> "$TMPDIR/fixture-scans"
      echo '[{"File":"candidate/example_test.go","RuleID":"generic-api-key","StartLine":1,"StartColumn":1,"EndLine":1,"EndColumn":6,"Secret":"SENSITIVE_CANARY"}]'
      exit 10
    fi
    if { [[ $RESULT == incoming_leak && ! -e candidate/.git ]]; } ||
       { [[ $RESULT == conflict_leak ]] && grep -q '^<<<<<<< ' candidate/file; } ||
       { [[ $RESULT == resolved_leak ]] && [[ $(cat candidate/file) == $'local\nconflicting' ]]; }; then
      echo '[{"File":"candidate/PRIVATE_CANARY","RuleID":"generic-api-key","StartLine":2,"StartColumn":3,"EndLine":2,"EndColumn":24,"Secret":"SENSITIVE_CANARY"}]'
      exit 10
    fi
    if [[ $RESULT == leak ]]; then echo '[{"File":"candidate/file","Secret":"SENSITIVE_CANARY"}]'; exit 10; fi
    echo '[]' ;;
  docker-compose)
    if [[ $* == 'version --short' ]]; then
      if [[ $RESULT == oldcompose ]]; then echo '2.40.3'; else echo '5.8.0'; fi
      exit 0
    fi
    if [[ $RESULT == oldcompose ]]; then touch "$TMPDIR/unexpected-render"; exit 1; fi
    if [[ $RESULT == badcompose ]]; then exit 1; fi
    extra=''
    if [[ $RESULT == hostnet ]]; then extra=',"network_mode":"host"'; fi
    context=/work/candidate
    if [[ $OSTYPE == darwin* ]]; then context=$PWD/candidate; fi
    if [[ $* == *'--project-directory /tmp'* ]]; then context=/tmp; fi
    printf '{"services":{"artex-bench":{"scale":0,"network_mode":"none","pull_policy":"never","restart":"no","image":"artex-bench:latest","build":{"context":"%s","dockerfile":"Dockerfile.bench"},"user":"10004:10004","read_only":true,"cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],"cpus":1,"pids_limit":50,"mem_limit":"1024"%s}}}\n' "$context" "$extra" ;;
  shellcheck) echo '[]' ;;
  trivy)
    if [[ $RESULT == twice && $(tail -1 candidate/file) == conflicting ]]; then
      echo '{"SchemaVersion":2,"Results":[{"Target":"file","Misconfigurations":[{"Severity":"HIGH","ID":"DS001"}]}]}'
      exit 0
    fi
    if [[ $RESULT == malformed ]]; then echo '{}'; exit; fi
    if [[ $RESULT == misconfig ]]; then
      echo '{"SchemaVersion":2,"Results":[{"Target":"Dockerfile","Misconfigurations":[{"Severity":"HIGH","ID":"DS001"}]}]}'
    else echo '{"SchemaVersion":2,"Results":[]}'; fi ;;
  osv-scanner)
    echo '{"results":[]}'
    if [[ $RESULT == unavailable ]]; then exit 127; fi ;;
esac
MOCK
chmod +x scanner
for tool in gitleaks shellcheck trivy osv-scanner docker-compose; do ln -s scanner "$tool"; done
cat > codex <<'MOCK'
#!/bin/bash
set -eu
[[ $* == *"--sandbox read-only"* ]]
prompt=$(cat)
if [[ ${RESULT:-} == outages || ${RESULT:-} == refusal_outage || ${COMBINED_RECOVERY:-} == yes ]]; then
  original_args=("$@")
  while [[ $1 != --output-last-message ]]; do shift; done
  case "$prompt" in
    'Reply exactly READY'*) step=probe ;;
    'Perform a fresh'*) step=review ;;
    'Task: conflicts'*) step=resolver ;;
    'Task: remediation'*) step=repair ;;
    *) exit 4 ;;
  esac
  echo "$step" >> "$TMPDIR/recovery.calls"
  if [[ $RESULT == refusal_outage ]]; then
    echo '403 forbidden, connection reset PRIVATE_CANARY' >&2
    exit 1
  fi
  if [[ $step == probe || $step == review ]] && [[ ! -s $2 && $(grep -c "^$step$" "$TMPDIR/recovery.calls") == 1 ]]; then
    if [[ $step == review && ${COMBINED_RECOVERY:-} == yes ]]; then exit 0; fi
    echo 'connection reset PRIVATE_CANARY' >&2
    exit 1
  fi
  set -- "${original_args[@]}"
fi
if [[ $prompt == 'Investigate redacted Gitleaks findings.'* ]]; then
  [[ -z ${MERGE_LOG-} && ! -e candidate && ! -e .git && $prompt != *CANARY* ]]
  echo investigate >> "$(dirname "$0")/calls"
  while [[ $1 != --output-last-message ]]; do shift; done
  python3 -I -c '
import json, sys
msg = json.loads(sys.stdin.read().splitlines()[-1])
assert msg["evidence"] == [{"id":1, "rule":"generic-api-key","evidence":"unknown-source"}]
print(json.dumps({"request":msg["request"],"votes":[{"id":1,"decision":"SYNTHETIC"}]}))
' <<< "$prompt" > "$2"
  exit 0
fi
if [[ $prompt == Perform* ]]; then [[ $* == *"--output-schema"* ]]; fi
if [[ $prompt == 'Review redacted Gitleaks fixture evidence.'* ]]; then
  [[ $* == *"--output-schema schema.json"* && $* == *"features.shell_tool=false"* ]]
  [[ $* == *"web_search="* && $* == *"--ignore-user-config"* && $* == *"--ephemeral"* ]]
  [[ -z ${MERGE_LOG-} && -z ${RESULT-} && -z ${MERGE_SCRATCH-} && ! -e candidate && ! -e .git ]]
  [[ $prompt != *CANARY* && $prompt != *example_test.go* && $prompt != *sample* ]]
  root=$(dirname "$0")
  echo vote >> "$root/calls"
  while [[ $1 != --output-last-message ]]; do shift; done
  python3 -I -c '
import json, sys
msg = json.loads(sys.stdin.read().splitlines()[-1])
assert msg["evidence"] == [{"id":1, "rule":"generic-api-key",
                            "unchanged_prefix":True, "other_unproven_hits_in_file":False}]
print(json.dumps({"request":msg["request"], "votes":[{"id":1, "decision":sys.argv[1]}]}))
' "$(cat "$root/vote")" <<< "$prompt" > "$2"
  exit 0
fi
while [[ $1 != --output-last-message ]]; do shift; done
exec > "$2"
echo "${prompt%%$'\n'*}" >> "$TMPDIR/calls"
case "$prompt" in
  'Reply exactly READY'*)
    case "$RESULT" in
      auth_fail) echo '401 Unauthorized PRIVATE_CANARY' >&2; exit 1 ;;
      network) echo 'request timed out PRIVATE_CANARY' >&2; exit 1 ;;
      model) echo 'model not supported PRIVATE_CANARY' >&2; exit 1 ;;
      options) echo 'unexpected argument PRIVATE_CANARY' >&2; exit 2 ;;
      storage) echo 'Read-only file system PRIVATE_CANARY' >&2; exit 1 ;;
      limit) echo '429 Too Many Requests PRIVATE_CANARY' >&2; exit 1 ;;
      access) echo '403 Forbidden PRIVATE_CANARY' >&2; exit 1 ;;
      command) echo READY; echo 'PRIVATE_CANARY' >&2; exit 1 ;;
      output) exit 0 ;;
      reply) echo 'READY PRIVATE_CANARY'; exit 0 ;;
      nul) printf 'READY\0'; exit 0 ;;
      crlf) printf ' READY\r\n'; exit 0 ;;
    esac
    echo READY
    exit 0 ;;
  'Task: conflicts'*)
    [[ $prompt == *'BLOCK <reason> <scope>'* ]]
    [[ $prompt == *'publication holds take priority'* && $(wc -l < conflicts) == 1 ]]
    case "$RESULT" in
      badkeep) echo KEEP_CUSTOM; exit ;;
      structured) printf '%s\n' '{"replacements":[{"file":1,"region":1,"text":"local\nconflicting\n"}]}'; exit ;;
      extra_region) printf '%s\n' '{"replacements":[{"file":1,"region":1,"text":"local\n"},null]}'; exit ;;
      stale_patch|repeat_patch|corrupt_patch|retry_refusal)
        if [[ $prompt == *'previous patch failed'* && $RESULT == retry_refusal ]]; then
          echo 'BLOCK privilege_boundary 1'; exit
        fi
        if [[ $prompt != *'previous patch failed'* || $RESULT == repeat_patch ]]; then
          if [[ $RESULT == corrupt_patch ]]; then
            printf '%s\n' '--- a/file' '+++ b/file' '@@ malformed' '-stale' '+resolved'
          else
            printf '%s\n' '--- a/file' '+++ b/file' '@@ -1 +1 @@' '-stale' '+resolved'
          fi
          exit
        fi ;;
      multi|multi_hold|multi_global|multi_cross|multi_staged)
        # Later requests may see completed groups, but their scope is still conflicted.
        grep -q '^<<<<<<< ' "candidate/$(cat conflicts)"
        if [[ $(cat conflicts) == docker-compose.yml ]]; then
          case $RESULT in
            multi_hold) echo 'BLOCK host_mount 1' ;;
            multi_global) echo 'BLOCK incomplete all' ;;
            multi_cross) printf 'local\nconflicting\n' >resolution
              diff -u -L a/file -L b/file candidate/file resolution || test $? = 1 ;;
            *) echo KEEP_CUSTOM ;;
          esac
          exit 0
        fi
        [[ $(cat conflicts) == file ]]
        if [[ $RESULT == multi_staged ]]; then echo 'BLOCK incomplete 1'; exit; fi ;;
      uncertain) echo 'BLOCK ambiguous PRIVATE_CANARY'; exit ;;
      scoped) echo 'BLOCK privilege_boundary 1'; exit ;;
      general) printf 'BLOCK incomplete all\r\n'; exit ;;
      badindex) echo 'BLOCK regression 2'; exit ;;
      badreason) echo 'BLOCK private_canary 1'; exit ;;
      multiline) printf 'BLOCK regression 1\nPRIVATE_CANARY\n'; exit ;;
      binary) printf 'BLOCK regression 1\0PRIVATE_CANARY'; exit ;;
      missing) exit 0 ;;
      resolverfail) echo PRIVATE_CANARY >&2; exit 1 ;;
      resolverauth) echo '401 login required PRIVATE_CANARY' >&2; exit 1 ;;
      invalidpatch) echo 'diff --git a/PRIVATE_CANARY b/PRIVATE_CANARY'; exit ;;
    esac
    if [[ $RESULT != combined && $RESULT != mixed && $RESULT != unrelated ]]; then
      printf '%s\n' '{"replacements":[{"file":1,"region":1,"text":"local\nconflicting\n"}]}'
      exit
    fi
    printf 'local\nconflicting\n' > resolution
    if [[ $RESULT == combined ]]; then
      if [[ $prompt == *'previous patch failed'* ]]; then
        printf '%s\n' '{"replacements":[{"file":1,"region":1,"text":"local\nconflicting\n"}]}'
        exit
      fi
      echo 'diff --git "a/file" "b/file"'
      diff -u -L '"a/file"' -L '"b/file"' candidate/file resolution || test $? = 1
    else
      diff -u -L a/file -L b/file candidate/file resolution || test $? = 1
    fi
    if [[ $RESULT == mixed ]]; then echo 'BLOCK PRIVATE_CANARY'; fi
    if [[ $RESULT == unrelated ]]; then
      printf 'other\n' > other
      echo 'diff --git a/feature b/feature'
      diff -u -L a/feature -L b/feature candidate/feature other || test $? = 1
    fi
    exit 0 ;;
  'Task: remediation'*)
    grep -q 'FIX' findings
    case "$RESULT" in
      cycle)
        if [[ $(cat candidate/file) == incoming ]]; then target=changed; else target=incoming; fi
        printf '%s\n' '--- a/file' '+++ b/file' '@@ -1 +1 @@' "-$(cat candidate/file)" "+$target" ;;
      twice)
        if [[ $(cat candidate/feature) == custom ]]; then
          printf '%s\n' '--- a/feature' '+++ b/feature' '@@ -1 +1 @@' '-custom' '+protected'
        else
          printf '%s\n' '--- a/file' '+++ b/file' '@@ -1,2 +1,2 @@' ' local' '-conflicting' '+verified'
        fi ;;
      combined|offscope)
        printf '%s\n' '--- a/feature' '+++ b/feature' '@@ -1 +1 @@' '-custom' '+protected' ;;
      invalid) echo 'no patch' ;;
      deletion) git -C candidate diff --no-index file /dev/null || test $? = 1 ;;
      *)
        printf '%s\n' '--- a/file' '+++ b/file' '@@ -1 +1 @@' "-$(cat candidate/file)" "+fixed-$(cat candidate/file)" ;;
    esac
    exit 0 ;;
esac
decision=APPROVE
commit=$(git -C candidate rev-parse HEAD)
case "$RESULT" in
  twice) if [[ $(cat candidate/feature) == custom || $(tail -1 candidate/file) == conflicting ]]; then decision=FIX; fi ;;
  combined) if [[ $(cat candidate/feature) == custom ]]; then decision=FIX; fi ;;
  timeout) sleep 10 ;;
  final_block) if [[ $prompt == *"the final pass"* ]]; then decision=BLOCK; fi ;;
  moved_main)
    if [[ $prompt == *"the final pass"* ]]; then
      git -C "$TMPDIR/local" update-ref refs/remotes/origin/main refs/heads/custom
    fi ;;
  block) decision=BLOCK ;;
  wrong) commit=another-commit ;;
  bad_json) echo 'SENSITIVE_CANARY'; exit 0 ;;
  missing) exit 0 ;;
  error) exit 3 ;;
  invalid|deletion|repeat|cycle|unsafe|offscope) decision=FIX ;;
  unchanged) if [[ $(cat candidate/file) == fixed-incoming ]]; then decision=FIX; fi ;;
  repair|reject_repair)
    if [[ $(cat candidate/file) == incoming ]]; then decision=FIX
    elif [[ $RESULT == reject_repair ]]; then decision=BLOCK; fi ;;
esac
items='[]'
if [[ $decision != APPROVE ]]; then
  action=repair
  if [[ $decision == BLOCK || $RESULT == unsafe ]]; then action=human_review; fi
  target=file
  if [[ $RESULT == twice && $(cat candidate/feature) == custom ]]; then target=feature; fi
  if [[ $RESULT == combined ]]; then target=feature; fi
  items=$(printf '[{"file":"%s","line":1,"reason":"host_mount","action":"%s","impact":"file_access","severity":"HIGH","functionality":"preserved","note":"SENSITIVE_CANARY"}]' "$target" "$action")
fi
printf '{"commit":"%s","decision":"%s","findings":%s}\n' "$commit" "$decision" "$items"
MOCK
cat > gh <<'MOCK'
#!/bin/bash
set -eu
if [[ $1 == auth ]]; then [[ $RESULT != github_fail ]]; exit; fi
if [[ $* == 'api --hostname github.com --method GET repos/BaaRai/ARTEX/git/ref/heads/main --jq .object.sha' ]]; then
  git -C ../upstream rev-parse main
  exit
fi
[[ $* == 'api --hostname github.com --method POST repos/brisbanewebdeveloper/ARTEX/merge-upstream -f branch=main' ]]
echo post >> "$TMPDIR/fork-mutations"
[[ ${SYNC_FAIL:-no} == no ]] || exit 1
git -C ../upstream push -q ../fork main:main
MOCK
chmod +x codex gh
git init -q -b main upstream
echo base > upstream/file
echo sample > upstream/example_test.go
printf 'old\r\n' > upstream/notes.md
git -C upstream add file example_test.go notes.md
git -C upstream commit -qm initial
git clone -q --bare upstream fork
git clone -q fork local
cd local
git config user.name Fixture
git config user.email test@example.invalid
url=https://github.com/brisbanewebdeveloper/ARTEX.git
git config "url.$temp/fork.insteadOf" "$url"
git remote set-url origin "$url"
git remote add upstream "$temp/upstream"
git switch -qc custom
mkdir -p scripts
cp ../merge_guard.py ../merge_conflicts.py ../merge_fixtures.py ../merge_checkpoint.py ../merge_host.py ../scanner_support.py ../compose_policy.py ../check-host-mounts.py scripts/
cp ../scripts/merge_review.sh scripts/
cp ../merge.sh .
echo custom > feature
touch docker-compose{,.ghcr,.bench,.egress,.sandbox,.selinux,.desktop,.ghidra}.yml
printf 'held\n' > docker-compose.yml
git add merge.sh feature scripts/merge_guard.py scripts/merge_conflicts.py scripts/merge_fixtures.py scripts/merge_checkpoint.py scripts/merge_host.py scripts/merge_review.sh scripts/scanner_support.py scripts/compose_policy.py scripts/check-host-mounts.py docker-compose*.yml
git commit -qm custom
git push -qu origin custom
base=$(git rev-parse HEAD)
original=$(git rev-parse main)
echo incoming > ../upstream/file
echo another-line >> ../upstream/example_test.go
git -C ../upstream commit -qam incoming
remote(){ git --git-dir=../fork rev-parse "$1"; }
reject(){
  if ./merge.sh --push </dev/null >../log 2>&1; then
    echo 'Unexpected merge success' >&2
    exit 1
  fi
  grep -Fq "$1" ../log || { cat ../log; exit 1; }
  test "$(git rev-parse HEAD)" = "$base"
  test "$(remote custom)" = "$base"
  if [[ -f .git/artex-merge.pause ]]; then
    ./merge.sh --abort >../abort-log 2>&1 || { cat ../abort-log; exit 1; }
    test ! -e .git/artex-merge.pause
  fi
}
export RESULT=pass
# A live-style check uses the same stdin and output file as a normal run.
before=$(git show-ref)
mkdir "$temp/temp space"
ln -s "$temp/temp space" "$temp/alias"
TMPDIR="$temp/alias" RESULT=crlf ./merge.sh --check-codex >../log 2>&1 || { cat ../log; exit 1; }
grep -q 'Codex preflight passed' ../log
if ./merge.sh --check-codex --push >../log 2>&1; then exit 1; fi
for failure in auth_fail network model options storage limit access command output reply nul; do
  if RESULT=$failure ./merge.sh --check-codex >../log 2>&1; then exit 1; fi
  case "$failure" in
    auth_fail) code=auth ;;
    nul) code=reply ;;
    *) code=$failure ;;
  esac
  grep -Fq "[codex-$code]" ../log || { cat ../log; exit 1; }
  summary=$(sed -n 's/^Review summary //p' ../log)
  grep -Fq "failure — codex-$code" "$summary"
  if grep -rFq PRIVATE_CANARY ../log .git/merge-reports; then exit 1; fi
done
test "$before" = "$(git show-ref)"
RESULT=outages ./merge.sh --audit-only >../recovery.log 2>&1 || {
  cat ../recovery.log
  test ! -f ../recovery.calls || cat ../recovery.calls
  summary=$(sed -n 's/^Review summary //p' ../recovery.log)
  exit 1
}
test "$(cat ../recovery.calls)" = $'probe\nprobe\nreview\nreview\nreview'
if RESULT=refusal_outage ./merge.sh --audit-only >>../recovery.log 2>&1; then exit 1; fi
test "$(wc -l < ../recovery.calls)" = 6
if grep -rFq PRIVATE_CANARY ../recovery.log .git/merge-reports; then exit 1; fi
test "$before" = "$(git show-ref)"
test "$(remote main)" = "$original"
test "$(remote custom)" = "$base"
touch unsaved
reject 'Save staged'
mv unsaved ../
git switch -q main
mkdir -p scripts
cp ../merge_guard.py ../merge_host.py ../scanner_support.py ../compose_policy.py ../check-host-mounts.py scripts/
cp ../scripts/merge_review.sh scripts/
cp ../merge.sh .
if ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Switch to custom' ../log
mv merge.sh ../main-copy
mv scripts ../main-scripts
git switch -q custom
refs=$(git show-ref)
# A global checkout hook must never run against the disposable candidate.
mkdir ../hooks
printf '%s\n' '#!/bin/bash' 'touch "$TMPDIR/unexpected-hook"' > ../hooks/post-checkout
chmod +x ../hooks/post-checkout
git config --file ../user-config core.hooksPath "$temp/hooks"
GIT_CONFIG_GLOBAL="$temp/user-config" ./merge.sh --audit-only
test ! -e "$temp/unexpected-hook"
./merge.sh --dry-run
test "$refs" = "$(git show-ref)"
test "$(remote main)" = "$original"
: > ../calls
echo REPEAT > ../vote
RESULT=fixture ./merge.sh --dry-run >../log 2>&1 || { cat ../log; exit 1; }
summary=$(sed -n 's/^Review summary //p' ../log)
grep -q 'rechecked, 1 of 1' "$summary"
grep -q 'identical-final, 1 of 1' "$summary"
test "$(grep -c '^vote$' ../calls)" = 1
test "$(grep -c '^Perform a fresh' ../calls)" = 2
test "$(wc -l <../fixture-scans)" = 6
test "$refs" = "$(git show-ref)"
# The next invocation cannot reuse the accepted decision. A refusal stops before Git.
echo BLOCK > ../vote
: > ../calls
if RESULT=fixture ./merge.sh --dry-run >../log 2>&1; then exit 1; fi
grep -q 'Gitleaks blocked incoming' ../log
grep -q 'declined, 0 of 1' "$(sed -n 's/^Review summary //p' ../log)"
test "$(grep -c '^vote$' ../calls)" = 1
test "$(wc -l <../fixture-scans)" = 7
if grep -Eq 'Task:|Perform a fresh' ../calls; then exit 1; fi
test "$refs" = "$(git show-ref)"
: > ../calls
if RESULT=incoming_leak ./merge.sh --dry-run >../log 2>&1; then exit 1; fi
grep -q 'Gitleaks blocked incoming with 1 unreviewed' ../log
summary=$(sed -n 's/^Review summary //p' ../log)
grep -q 'generic-api-key at .* 2:3:2:24' "$summary"
grep -q 'unknown-source — hold' "$summary"
test "$(grep -c '^investigate$' ../calls)" = 1
if grep -Eq 'Task:|Perform a fresh' ../calls || grep -q 'Automatic merge' ../log; then exit 1; fi
if grep -rEq 'PRIVATE_CANARY|SENSITIVE_CANARY' ../log .git/merge-reports; then exit 1; fi
test "$refs" = "$(git show-ref)"
if ./merge.sh --audit-only --push; then exit 1; fi
if RESULT=repeat ./merge.sh --audit-only; then exit 1; fi
if RESULT=timeout MERGE_TIMEOUT_SECONDS=1 ./merge.sh --audit-only; then exit 1; else test "$?" = 124; fi
if RESULT=repeat ./merge.sh --dry-run --max-iterations 1 >../log 2>&1; then exit 1; fi
grep -q 'Repair limit reached' ../log
test "$refs" = "$(git show-ref)"
# Each independent host-sensitive change must stop the disposable merge.
for sensitive in scripts/test-host-safety.sh deploy/helm/example.yaml .github/workflows/example.yml web/package.json nested/host.sh server/update_check.go cmd/artex-review/viewer.html evidence/exportverify/verify.go; do
  mkdir -p "../upstream/$(dirname "$sensitive")"
  echo '{}' > "../upstream/$sensitive"
  git -C ../upstream add "$sensitive"
  git -C ../upstream commit -qm 'touch host-sensitive input'
  if ./merge.sh --dry-run >../log 2>&1; then exit 1; fi
  grep -q 'Host-sensitive files changed' ../log
  grep -Fq 'Manual review required for protected paths (1)' "$(sed -n 's/^Review summary //p' ../log)"
  grep -Fq 'Incoming protected paths for review — 1' "$(sed -n 's/^Review summary //p' ../log)"
  summary=$(sed -n 's/^Review summary //p' ../log)
  grep -Fq 'Compared with custom — incoming-only 1' "$summary"
  grep -Fq 'Candidate changes — added 1' "$summary"
  grep -q '"reason": "host-review"' "${summary%/*}/blockers.json"
  test "$refs" = "$(git show-ref)"
  test "$(remote main)" = "$original"
  git -C ../upstream revert --no-edit HEAD >/dev/null
done
# Protected manifests and ambiguous syntax cannot be repaired automatically.
for input in web/package.json sample.json; do
  mkdir -p ../upstream/web
  if [[ $input == web/package.json ]]; then
    printf '{"keep":true,}  \n' > "../upstream/$input"
    reason=diff-check
  else
    printf '{"broken":}\n' > "../upstream/$input"
    reason=json-review
  fi
  git -C ../upstream add "$input"
  git -C ../upstream commit -qm 'ambiguous or protected input'
  if ./merge.sh --dry-run >../log 2>&1; then exit 1; fi
  summary=$(sed -n 's/^Review summary //p' ../log)
  grep -q "Validation — $reason" "$summary" || { cat ../log; exit 1; }
  if grep -q json-normalized "$summary"; then exit 1; fi
  test "$refs" = "$(git show-ref)"
  git -C ../upstream revert --no-edit HEAD >/dev/null
done
RESULT=auth_fail reject 'Codex preflight failed [codex-auth]'
RESULT=github_fail reject 'GitHub authentication failed'
touch -t 200101010101 "$XDG_CACHE_HOME/osv-scalibr/Go/all.zip"
reject 'Go cache missing, expired or invalid'
touch "$XDG_CACHE_HOME/osv-scalibr/Go/all.zip"
RESULT=oldcompose reject 'Docker Compose 5.8.0 is required for static verification.'
test ! -e "$temp/unexpected-render"
test "$(remote main)" = "$original"
for RESULT in misconfig hostnet; do
  reject 'Fork sync blocked'
  if ./merge.sh --audit-only >../log 2>&1; then exit 1; fi
  grep -q 'No approved merge' ../log
done
RESULT=pass
SYNC_FAIL=yes reject 'GitHub fork sync failed'
test "$(remote main)" = "$original"
test "$(git rev-parse main)" = "$original"
requests=$(wc -l < ../fork-mutations)
reject 'Prior fork sync uncertain'
test "$(wc -l < ../fork-mutations)" = "$requests"
# Simulate a response lost after the server eventually updated its branch.
git -C ../upstream push -q ../fork main:main
state=.git/artex-merge.pause
./merge.sh --status >../status
grep -q 'No paused merge' ../status
if RESULT=incoming_leak ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Gitleaks blocked incoming' ../log || { cat ../log; exit 1; }
test "$(wc -l < ../fork-mutations)" = "$requests"
summary=$(sed -n 's/^Review summary //p' ../log)
grep -q '"reason": "credential-review"' "${summary%/*}/blockers.json"
grep -q 'unclassified, review required' "$summary"
test -f "$state"
cp "$state" ../pins
./merge.sh --status >../status
grep -q 'Paused stage incoming' ../status
grep -q "$base" ../status
# A dirty checkout can report the pinned metadata, never resume or sync.
: > ../calls
printf 'PRIVATE_CANARY\n' > PRIVATE_CANARY
if SYNC_FAIL=yes ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Save staged' ../log
grep -q 'Preliminary protected paths' ../log
test "$(cat PRIVATE_CANARY)" = PRIVATE_CANARY
test ! -s ../calls
if grep -q PRIVATE_CANARY ../log; then exit 1; fi
cmp "$state" ../pins
mv PRIVATE_CANARY ../
for option in --push '--max-iterations 1'; do
  read -ra args <<< "$option"
  if ./merge.sh "${args[@]}" >../log 2>&1; then exit 1; fi
  grep -q 'merge is paused' ../log
  cmp "$state" ../pins
done
test ! -s ../calls
if SYNC_FAIL=yes RESULT=incoming_leak ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Gitleaks blocked incoming' ../log
grep -q 'checkpoint — auto-continue' "$(sed -n 's/^Review summary //p' ../log)"
cmp "$state" ../pins
if ./merge.sh --resolve >../log 2>&1; then exit 1; fi
grep -q 'No pending conflicts' ../log
if SYNC_FAIL=yes RESULT=incoming_leak ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'Gitleaks blocked incoming' ../log
cmp "$state" ../pins
if SYNC_FAIL=yes RESULT=block ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'Review blocked' ../log || { cat ../log; exit 1; }
./merge.sh --status >../status
grep -q 'Paused stage candidate' ../status
test ! -e resume.bundle
./merge.sh --abort >../log 2>&1
test "$(git rev-parse HEAD)" = "$base"
for RESULT in block wrong bad_json; do reject 'Review blocked'; done
test "$(remote main)" = "$(git -C ../upstream rev-parse main)"
test "$(git rev-parse main)" = "$(remote main)"
for RESULT in leak unavailable malformed badcompose; do reject 'Security or regression check failed'; done
for RESULT in final_block unsafe; do reject 'No approved merge'; done
RESULT=missing reject 'Missing Codex verdict'
RESULT=error reject 'Codex review failed'
RESULT=cycle reject 'Repeated candidate tree'
RESULT=offscope reject 'Unrelated remediation edit'
RESULT=invalid reject 'Invalid remediation patch'
RESULT=deletion reject 'Unexpected file type'
RESULT=reject_repair reject 'No approved merge'
: > ../calls
RESULT=repeat reject 'No progress'
test "$(grep -c '^Task: remediation' ../calls)" = 2
test "$(grep -c '^Perform a fresh' ../calls)" = 3
: > ../calls
RESULT=repair ./merge.sh --push
test "$(grep -c '^Perform a fresh' ../calls)" = 3
test "$(cat file)" = fixed-incoming
test "$(cat feature)" = custom
test "$(remote custom)" = "$(git rev-parse HEAD)"
test "$(git rev-parse HEAD^1)" = "$base"
test "$(git rev-parse HEAD^2)" = "$(git -C ../upstream rev-parse HEAD)"
: > ../calls
RESULT=pass
./merge.sh | grep 'Nothing to merge'
test "$(grep -c '^Perform a fresh' ../calls)" = 2
if grep -qr SENSITIVE_CANARY .git/merge-reports; then exit 1; fi
RESULT=pass
old=$(git rev-parse HEAD)
RESULT=unchanged ./merge.sh
test "$(git rev-parse HEAD^)" = "$old"
test "$(cat file)" = fixed-fixed-incoming
test "$(remote custom)" = "$old"
echo local > file
git commit -qam local
git push -q origin custom
base=$(git rev-parse HEAD)
echo conflicting > ../upstream/file
git -C ../upstream commit -qam conflicting
# A delete/modify conflict requires manual review, even with clean scans.
git -C ../upstream rm -q file
git -C ../upstream commit -qm deletion
: > ../calls
if ./merge.sh --dry-run >../log 2>&1; then exit 1; fi
grep -q 'Structural, mode or unsupported path conflict' ../log
grep -q 'structural at' "$(sed -n 's/^Review summary //p' ../log)"
if grep -Eq 'Task:|Perform a fresh' ../calls; then exit 1; fi
test "$(git rev-parse HEAD)" = "$base"
git -C ../upstream revert --no-edit HEAD >/dev/null
: > ../calls
RESULT=conflict_leak reject 'Gitleaks blocked conflicted'
summary=$(sed -n 's/^Review summary //p' ../log)
grep -q 'both-modified' "$summary"
grep -q 'Gitleaks (conflicted) .*blocked' "$summary"
if grep -Eq 'Task:|Perform a fresh' ../calls; then exit 1; fi
RESULT=resolved_leak reject 'Gitleaks blocked candidate'
grep -q '^Task: conflicts' ../calls
if grep -q 'Perform a fresh' ../calls; then exit 1; fi
if grep -rEq 'PRIVATE_CANARY|SENSITIVE_CANARY' ../log .git/merge-reports; then exit 1; fi
check_stop(){
  echo "Checking resolver stop $1"
  : > ../calls
  RESULT=$1 reject "$2"
  summary=$(sed -n 's/^Review summary //p' ../log)
  details=${summary%/*}/remediation.json
  grep -Fq "Conflict resolver — $3" "$summary" || { echo "Missing decision $3" >&2; exit 1; }
  grep -Fq '"event": "conflict-decision"' "$details" || { echo "Missing event for $1" >&2; exit 1; }
  if grep -Eiq 'private_canary|sensitive_canary' ../log || grep -riEq 'private_canary|sensitive_canary' .git/merge-reports; then exit 1; fi
  if grep -Eq 'Perform a fresh|Task: remediation' ../calls; then exit 1; fi
}
for reply in uncertain badindex badreason multiline binary; do
  check_stop "$reply" 'Codex declined conflicts' 'declined (unspecified)'
  grep -q '"location": null' "$details"
done
check_stop scoped 'Codex declined conflicts' 'declined (privilege_boundary)'
fingerprint=$(printf file | sha256sum | cut -c1-20)
grep -Fq "declined (privilege_boundary) at \`$fingerprint\`" "$summary"
test "$(grep -c "\"location\": \"$fingerprint\"" "$details")" = 2
check_stop general 'Codex declined conflicts' 'declined (incomplete)'
grep -q '"location": null' "$details"
check_stop missing 'Missing conflicts proposal' missing-reply
test "$(grep -c '^Task: conflicts' ../calls)" = 1
check_stop resolverfail 'Codex conflicts failed' resolver-failed
check_stop mixed 'Codex declined conflicts' 'declined (unspecified)'
test "$(grep -c '^Task: conflicts' ../calls)" = 1
check_stop invalidpatch 'Invalid conflicts patch' invalid-patch
check_stop unrelated 'Unrelated conflict edit' unrelated-edit
check_stop badkeep 'Invalid conflicts proposal' invalid-reply
check_stop extra_region 'Invalid conflicts proposal' invalid-reply
check_stop repeat_patch 'No progress correcting patch' no-progress
test "$(grep -c '^Task: conflicts' ../calls)" = 2
check_stop retry_refusal 'Codex declined conflicts' 'declined (privilege_boundary)'
test "$(grep -c '^Task: conflicts' ../calls)" = 2
for result in structured stale_patch corrupt_patch; do
  echo "Checking structured recovery $result"
  : > ../calls
  RESULT=$result ./merge.sh --dry-run >../log 2>&1 || { cat ../log; exit 1; }
  summary=$(sed -n 's/^Review summary //p' ../log)
  grep -q 'patch-validated at' "$summary"
  if [[ $result == structured ]]; then
    test "$(grep -c '^Task: conflicts' ../calls)" = 1
  else
    test "$(grep -c '^Task: conflicts' ../calls)" = 2
    grep -q 'mechanical-retry' "$summary"
  fi
done
# A scoped refusal permits independent analysis but never a candidate commit.
echo incoming > ../upstream/docker-compose.yml
git -C ../upstream add docker-compose.yml
git -C ../upstream commit -qm 'conflicting Compose input'
for result in multi_hold multi_global multi_cross multi; do
  echo "Checking dependency outcome $result"
  : > ../calls
  code=0
  RESULT=$result ./merge.sh --dry-run >../log 2>&1 || code=$?
  summary=$(sed -n 's/^Review summary //p' ../log)
  case $result in
    multi_hold)
      test "$code" != 0
      grep -q 'declined (host_mount)' "$summary"
      grep -q 'patch-validated at' "$summary"
      grep -q '"reason": "host_mount"' "${summary%/*}/blockers.json"
      test "$(grep -c '^Task: conflicts' ../calls)" = 2 ;;
    multi_global)
      test "$code" != 0
      grep -q 'declined (incomplete)' "$summary"
      test "$(grep -c '^Task: conflicts' ../calls)" = 1 ;;
    multi_cross)
      test "$code" != 0
      grep -q 'unrelated-edit' "$summary" ;;
    multi)
      test "$code" = 0 || { cat ../log; exit 1; }
      grep -q 'custom-preserved at' "$summary"
      grep -q 'patch-validated at' "$summary"
      grep -q 'Gitleaks (candidate) .*passed' "$summary"
      test "$(grep -c '^Perform a fresh' ../calls)" = 2 ;;
  esac
  if [[ $result != multi ]] && grep -q '^Perform a fresh' ../calls; then exit 1; fi
  test "$(git rev-parse HEAD)" = "$base"
done
state=.git/artex-merge.pause
if RESULT=multi_staged ./merge.sh >../log 2>&1; then exit 1; fi
cp "$state" ../group-progress
: > ../calls
if SYNC_FAIL=yes RESULT=resolverfail ./merge.sh >../log 2>&1; then exit 1; fi
summary=$(sed -n 's/^Review summary //p' ../log)
grep -q 'Conflict group compose-.* — restored' "$summary"
grep -q 'declined (incomplete)' "$summary"
if grep -Eq '^Task: conflicts|^Perform a fresh' ../calls; then exit 1; fi
cmp "$state" ../group-progress
./merge.sh --abort >../log 2>&1
echo '{}' > ../upstream/docker-compose.extra.yml
git -C ../upstream add docker-compose.extra.yml
git -C ../upstream commit -qm 'unreviewed overlay'
if RESULT=multi_hold ./merge.sh --dry-run >../log 2>&1; then exit 1; fi
grep -q 'Preliminary CP-009 — 1' "$(sed -n 's/^Review summary //p' ../log)"
git -C ../upstream revert --no-edit HEAD >/dev/null
git -C ../upstream revert --no-edit HEAD~2 >/dev/null
test "$(cat file)" = local
RESULT=block reject 'Review blocked'
# Recreate only the unresolved merge. Then reuse the checked candidate across
# a failed review, without syncing the fork or retaining an approval.
state=.git/artex-merge.pause
if RESULT=resolverauth ./merge.sh >../log 2>&1; then exit 1; fi
./merge.sh --status >../auth-status
grep -q 'resolver-auth' ../auth-status
if grep -q PRIVATE_CANARY ../auth-status; then exit 1; fi
cp "$state" ../conflict-pins-only
if RESULT=scoped ./merge.sh >../log 2>&1; then exit 1; fi
test -f "$state"
cp "$state" ../conflict-pins
: > ../calls
if SYNC_FAIL=yes RESULT=scoped ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Codex declined conflicts' ../log
if grep -q '^Task: conflicts' ../calls; then exit 1; fi
cmp "$state" ../conflict-pins
# Neither automatic nor explicit restart can erase a refusal on unchanged inputs.
advanced=$(git commit-tree -m advanced 'HEAD^{tree}' -p "$base")
git update-ref refs/heads/custom "$advanced" "$base"
if ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'Checkpoint branches changed' ../log
: > ../calls
for option in '' '--restart'; do
  if SYNC_FAIL=yes RESULT=scoped ./merge.sh ${option:+"$option"} >../log 2>&1; then exit 1; fi
  grep -q 'Saved refusal retained' ../log || { cat ../log; exit 1; }
  cmp "$state" ../conflict-pins
  test ! -s ../calls
done
test "$(git rev-parse HEAD)" = "$advanced"
./merge.sh --status >../status
grep -q 'Paused stage conflicts' ../status
grep -q "Pinned custom $base" ../status
grep -q "Pinned main $(git rev-parse main)" ../status
cp ../conflict-pins-only "$state"
git update-ref refs/heads/custom "$base" "$advanced"
if SYNC_FAIL=yes RESULT=block ./merge.sh --resolve >../log 2>&1; then exit 1; fi
grep -q 'Review blocked' ../log || { cat ../log; exit 1; }
if ./merge.sh --resolve >../log 2>&1; then exit 1; fi
grep -q 'No pending conflicts' ../log
cp "$state" ../saved
git update-ref refs/heads/custom "$advanced" "$base"
if ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Saved work retained' ../log
cmp "$state" ../saved
git update-ref refs/heads/custom "$base" "$advanced"
printf 'damage' >> "$state"
if ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Checkpoint unavailable or invalid' ../log
if ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'Checkpoint unavailable or invalid' ../log
cp ../saved "$state"
git update-ref refs/heads/main "$original"
if ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Checkpoint branches changed' ../log
cmp "$state" ../saved
if ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'Checkpoint branches changed' ../log
git update-ref refs/heads/main "$(remote main)"
if ./merge.sh --continue --push >../log 2>&1; then exit 1; fi
test "$(git rev-parse HEAD)" = "$base"
test "$(remote custom)" = "$base"
: > ../calls
if SYNC_FAIL=yes RESULT=final_block ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'No approved merge' ../log || { cat ../log; exit 1; }
test "$(grep -c '^Perform a fresh' ../calls)" = 2
if grep -q '^Task: conflicts' ../calls; then exit 1; fi
cmp "$state" ../saved
if ./merge.sh --inspect-host </dev/null >../log 2>&1; then exit 1; fi
grep -q 'Inspection needs an interactive terminal' ../log
if ./merge.sh --continue --review-host deadbeef </dev/null >../log 2>&1; then exit 1; fi
grep -q 'Host review requires an interactive terminal' ../log
python3 -IB - <<'INSPECT'
import os
import pty
import subprocess
import tty
primary, terminal = pty.openpty()
tty.setraw(terminal)
os.write(primary, b"\n")
result = subprocess.run(["bash", "./merge.sh", "--inspect-host"], stdin=terminal, stderr=terminal,
                        stdout=subprocess.DEVNULL, timeout=30)
assert result.returncode == 0 and b"Review ID" in os.read(primary, 8192)
INSPECT
cmp "$state" ../saved
./merge.sh --abort >../log 2>&1
test ! -e "$state"
if ./merge.sh --continue >../log 2>&1; then exit 1; fi
# Exercise conflict resolution, review, repair and independent re-review together.
: > ../calls
RESULT=combined ./merge.sh --dry-run </dev/null >../log 2>&1 || { cat ../log; exit 1; }
grep -q 'Conflict resolver — patch-validated' "$(sed -n 's/^Review summary //p' ../log)"
test "$(grep -c '^Perform a fresh' ../calls)" = 3
test "$(grep -c '^Task: conflicts' ../calls)" = 2
test "$(grep -c '^Task: remediation' ../calls)" = 1
test ! -e "$state"
: > ../calls
: > ../recovery.calls
RESULT=twice COMBINED_RECOVERY=yes ./merge.sh >../log 2>&1 || { cat ../log ../recovery.calls; exit 1; }
test "$(cat ../recovery.calls)" = $'probe\nprobe\nresolver\nreview\nreview\nrepair\nreview\nrepair\nreview\nreview' ||
  { cat ../recovery.calls; exit 1; }
report=$(sed -n 's/^Merge report //p' ../log)
python3 -IB - "$report" "$(git rev-parse HEAD)" <<'RECOVERED'
import json, sys
from pathlib import Path
events = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
attempts = [row for row in events if row["event"] == "recovery-attempt"]
assert [(x["operation"], x["cause"], x["attempt"]) for x in attempts] == [
    ("probe", "resolver-transient", 1), ("review-request", "resolver-empty", 1)]
assert [e["value"] for e in events if e["event"] == "approved"] == [sys.argv[2], sys.argv[2]]
assert [e["value"] for e in events if e["event"] == "applied"] == [sys.argv[2]]
assert not any(e["event"] == "pushed" for e in events)
assert [e["value"] for e in events if e["event"] == "phase"] == ["review", "review", "review", "final"]
assert sum(e["event"] == "scanners" for e in events) >= 5
assert [e["value"] for e in events if e["event"] == "repair"] == ["1", "2"]
assert [e["effective"] for e in events if e["event"] == "codex"] == ["FIX", "FIX", "APPROVE", "APPROVE"]
assert not [e for e in events if e["event"] == "host-confirmed"]
assert events[-1]["result"] == "passed"
RECOVERED
if grep -rFq PRIVATE_CANARY ../log .git/merge-reports; then exit 1; fi
test "$(grep -c '^Perform a fresh' ../calls)" = 4
test "$(grep -c '^Task: conflicts' ../calls)" = 1
test "$(grep -c '^Task: remediation' ../calls)" = 2
test ! -e "$state"
test "$(cat feature)" = protected
test "$(git rev-parse HEAD^1)" = "$base"
test "$(git rev-parse HEAD^2)" = "$(remote main)"
test "$(cat file)" = "$(printf 'local\nverified')"
test "$(remote custom)" = "$base"
test "$(remote main)" = "$(git -C ../upstream rev-parse main)"
test "$(git rev-parse main)" = "$(remote main)"
test -z "$(git status --porcelain)"
# A paused review resumes from the pinned candidate even if sync is offline.
base=$(git rev-parse HEAD)
echo followup > ../upstream/followup
git -C ../upstream add followup
git -C ../upstream commit -qm followup
if RESULT=final_block ./merge.sh >../log 2>&1; then exit 1; fi
test -f "$state"
test "$(git rev-parse HEAD)" = "$base"
cp "$state" ../before-move
if SYNC_FAIL=yes RESULT=moved_main ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'Main changed during review' ../log
grep -q 'failure — main-moved' "$(sed -n 's/^Review summary //p' ../log)"
test "$(git rev-parse HEAD)" = "$base"
cmp "$state" ../before-move
git update-ref refs/remotes/origin/main "$(remote main)" "$base"
: > ../calls
SYNC_FAIL=yes RESULT=pass ./merge.sh >../log 2>&1 || { cat ../log; exit 1; }
grep -q 'checkpoint — auto-continue' "$(sed -n 's/^Review summary //p' ../log)"
grep -q 'checkpoint — restored' "$(sed -n 's/^Review summary //p' ../log)"
test "$(grep -c '^Perform a fresh' ../calls)" = 2
test "$(git rev-parse HEAD^1)" = "$base"
test "$(git rev-parse HEAD^2)" = "$(remote main)"
test ! -e "$state"
test "$(cat followup)" = followup
# Incoming checkpoints also restart automatically on a strict descendant.
printf '{"value": 1,}   \n' > ../upstream/sample.json
printf 'new\r\n' > ../upstream/notes.md
git -C ../upstream add sample.json notes.md
git -C ../upstream commit -qm json
if RESULT=incoming_leak ./merge.sh >../log 2>&1; then exit 1; fi
if ./merge.sh --restart >../log 2>&1; then exit 1; fi
grep -q 'requires a new descendant' ../log
git commit --allow-empty -qm 'independent review change'
base=$(git rev-parse HEAD)
if ./merge.sh --continue >../log 2>&1; then exit 1; fi
grep -q 'Checkpoint branches changed' ../log
./merge.sh --status >../status
grep -q 'Eligible for an automatic restart' ../status
cp "$state" ../old-pins
for other in "$(git commit-tree -m divergent 'HEAD^{tree}')" \
             "$(git commit-tree -m integrated 'HEAD^{tree}' -p HEAD -p main)"; do
  git update-ref refs/heads/custom "$other" "$base"
  if ./merge.sh >../log 2>&1; then exit 1; fi
  grep -Eq 'requires a new descendant|already integrated' ../log
  cmp "$state" ../old-pins
  git update-ref refs/heads/custom "$base" "$other"
done
if SYNC_FAIL=yes RESULT=incoming_leak ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Gitleaks blocked incoming' ../log
grep -q 'checkpoint — auto-restart' "$(sed -n 's/^Review summary //p' ../log)"
./merge.sh --status >../status
grep -q "Pinned custom $base" ../status
test "$(git rev-parse HEAD)" = "$base"
cp ../old-pins "$state"
SYNC_FAIL=yes RESULT=pass ./merge.sh --restart >../log 2>&1 || { cat ../log; exit 1; }
summary=$(sed -n 's/^Review summary //p' ../log)
grep -q 'Gitleaks (incoming) .*passed' "$summary"
grep -q 'json-normalized' "$summary"
grep -q 'crlf-verified' "$summary"
cmp notes.md ../upstream/notes.md
test "$(cat sample.json)" = '{"value": 1}'
test "$(git rev-parse HEAD^1)" = "$base"
test "$(git rev-parse HEAD^2)" = "$(remote main)"
test ! -e "$state"
# Auto-restart can finish locally after a fresh scan and two approvals.
echo approved >> ../upstream/followup
git -C ../upstream commit -qam 'more incoming work'
if RESULT=incoming_leak ./merge.sh >../log 2>&1; then exit 1; fi
git commit --allow-empty -qm 'reviewed fix'
base=$(git rev-parse HEAD)
before=$(remote custom)
: > ../calls
SYNC_FAIL=yes RESULT=pass ./merge.sh >../log 2>&1 || { cat ../log; exit 1; }
summary=$(sed -n 's/^Review summary //p' ../log)
grep -q 'checkpoint — auto-restart' "$summary"
grep -q 'Gitleaks (incoming) .*passed' "$summary"
test "$(grep -c '^Perform a fresh' ../calls)" = 2
test "$(git rev-parse HEAD^1)" = "$base"
test "$(git rev-parse HEAD^2)" = "$(remote main)"
test "$(remote custom)" = "$before"
test ! -e "$state"
if grep -rEq 'PRIVATE_CANARY|SENSITIVE_CANARY' .git/merge-reports; then exit 1; fi
base=$(git rev-parse HEAD)
local_commit=$(git commit-tree -m private 'main^{tree}' -p main)
git update-ref refs/heads/main "$local_commit"
if ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'local main could not fast-forward' ../log
test "$(git rev-parse HEAD)" = "$base"
test "$(git rev-parse main)" = "$local_commit"
python3 -I - <<'CHECK'
import json
from pathlib import Path
reports = list(Path(".git/merge-reports").glob("*.jsonl"))
assert reports
reasons = set()
for report in reports:
    bundle = report.with_suffix("")
    assert (bundle/"summary.md").is_file()
    for name in ("findings", "remediation", "regression", "verification", "blockers"):
        json.loads((bundle/(name+".json")).read_text())
    assert report.stat().st_mode & 0o077 == 0
    events = [json.loads(line) for line in report.read_text().splitlines()]
    reasons.update(e["reason"] for e in events if e["event"] == "codex")
    assert events[-1]["event"] == "complete"
    if events[-1]["result"] == "passed":
        approvals = [x["value"] for x in events if x["event"] == "approved"]
        if any(e["event"] == "checkpoint" and e["value"] == "discarded" for e in events):
            assert not approvals and not any(e["event"] == "applied" for e in events)
        elif any(e["event"] == "mode" and e["value"] == "inspect-host" for e in events):
            assert [e["event"] for e in events] == ["start", "mode", "complete"]
        elif any(e["event"] == "mode" and e["value"] == "check-codex" for e in events):
            assert not approvals
            assert [e["event"] for e in events] == ["start", "mode", "preflight", "preflight", "complete"]
            assert events[-2]["value"] == "codex-ready"
        else:
            assert len(approvals) == 2 and approvals[0] == approvals[1]
assert {"model_verdict", "unsafe_or_final_repair", "scanner_disagreement"} <= reasons
CHECK
echo 'Merge checks passed'
