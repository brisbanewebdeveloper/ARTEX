#!/usr/bin/env bash
# Local fixtures only. No network, real Codex calls or ARTEX commands.
set -euo pipefail
cd "$(dirname "$0")/.."
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=test@example.invalid
cp merge.sh "$temp"
cd "$temp"
export PATH="$temp:$PATH" TMPDIR="$temp"
cat > codex <<'MOCK'
#!/bin/bash
set -eu
[[ $* == *"--sandbox read-only"* ]]
prompt=$(cat)
while [[ $1 != --output-last-message ]]; do shift; done
exec > "$2"
echo "${prompt%%$'\n'*}" >> "$TMPDIR/calls"
case "$prompt" in
  'Task: conflicts'*)
    [[ $RESULT != uncertain ]] || { echo 'BLOCK ambiguous'; exit; }
    printf 'local\nconflicting\n' > resolution
    diff -u -L a/file -L b/file candidate/file resolution || test $? = 1
    if [[ $RESULT == unrelated ]]; then
      printf 'other\n' > other
      echo 'diff --git a/feature b/feature'
      diff -u -L a/feature -L b/feature candidate/feature other || test $? = 1
    fi
    exit 0 ;;
  'Task: remediation'*)
    grep -q '^FIX file' findings
    case "$RESULT" in
      combined)
        printf '%s\n' '--- a/feature' '+++ b/feature' '@@ -1 +1 @@' '-custom' '+protected' ;;
      invalid) echo 'no patch' ;;
      deletion) git -C candidate diff --no-index file /dev/null || test $? = 1 ;;
      *)
        printf '%s\n' '--- a/file' '+++ b/file' '@@ -1 +1 @@' "-$(cat candidate/file)" "+fixed-$(cat candidate/file)" ;;
    esac
    exit 0 ;;
esac
case "$RESULT" in
  combined)
    if [[ $(cat candidate/feature) == custom ]]; then
      echo 'FIX file feature - simulated host issue'
    else
      echo "APPROVE $(git -C candidate rev-parse HEAD)"
    fi ;;
  block) echo "BLOCK fixture" ;;
  wrong) echo "APPROVE another-commit" ;;
  missing) ;;
  error) exit 3 ;;
  invalid|deletion|repeat) echo 'FIX file - test issue' ;;
  repair|reject_repair)
    if [[ $(cat candidate/file) == incoming ]]; then
      echo 'FIX file - test issue'
    elif [[ $RESULT == reject_repair ]]; then
      echo 'BLOCK still unsafe'
    else
      echo "APPROVE $(git -C candidate rev-parse HEAD)"
    fi ;;
  *) echo "APPROVE $(git -C candidate rev-parse HEAD)" ;;
esac
MOCK
cat > gh <<'MOCK'
#!/bin/bash
set -eu
[[ $* == 'api --hostname github.com --method POST repos/brisbanewebdeveloper/ARTEX/merge-upstream -f branch=main' ]]
[[ ${SYNC_FAIL:-no} == no ]] || exit 1
git -C ../upstream push -q ../fork main:main
MOCK
chmod +x codex gh
git init -q -b main upstream
echo base > upstream/file
git -C upstream add file
git -C upstream commit -qm initial
git clone -q --bare upstream fork
git clone -q fork local
cd local
git config user.name Fixture
git config user.email test@example.invalid
url=https://github.com/brisbanewebdeveloper/ARTEX.git
git config "url.$temp/fork.insteadOf" "$url"
git remote set-url origin "$url"
git switch -qc custom
cp ../merge.sh .
echo custom > feature
git add merge.sh feature
git commit -qm custom
git push -qu origin custom
base=$(git rev-parse HEAD)
original=$(git rev-parse main)
echo incoming > ../upstream/file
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
}
export RESULT=pass
touch unsaved
reject 'Save staged'
mv unsaved ../
git switch -q main
cp ../merge.sh .
if ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'Switch to custom' ../log
mv merge.sh ../main-copy
git switch -q custom
SYNC_FAIL=yes reject 'GitHub fork sync failed'
test "$(remote main)" = "$original"
test "$(git rev-parse main)" = "$original"
for RESULT in block wrong; do reject 'Review blocked'; done
test "$(remote main)" = "$(git -C ../upstream rev-parse main)"
test "$(git rev-parse main)" = "$(remote main)"
RESULT=missing reject 'Missing Codex verdict'
RESULT=error reject 'Codex review failed'
RESULT=invalid reject 'Invalid remediation patch'
RESULT=deletion reject 'Unexpected file type'
RESULT=reject_repair reject 'BLOCK still unsafe'
: > ../calls
RESULT=repeat reject 'No approved merge'
test "$(grep -c '^Task: remediation' ../calls)" = 2
test "$(grep -c '^Perform a fresh' ../calls)" = 3
: > ../calls
RESULT=repair ./merge.sh --push
test "$(grep -c '^Perform a fresh' ../calls)" = 2
test "$(cat file)" = fixed-incoming
test "$(cat feature)" = custom
test "$(remote custom)" = "$(git rev-parse HEAD)"
test "$(git rev-parse HEAD^1)" = "$base"
test "$(git rev-parse HEAD^2)" = "$(git -C ../upstream rev-parse HEAD)"
./merge.sh | grep 'Nothing to merge'
echo local > file
git commit -qam local
git push -q origin custom
base=$(git rev-parse HEAD)
echo conflicting > ../upstream/file
git -C ../upstream commit -qam conflicting
RESULT=uncertain reject 'Codex declined conflicts'
RESULT=unrelated reject 'Unrelated conflict edit'
test "$(cat file)" = local
RESULT=block reject 'Review blocked'
# Exercise conflict resolution, review, repair and independent re-review together.
: > ../calls
RESULT=combined ./merge.sh </dev/null
test "$(grep -c '^Perform a fresh' ../calls)" = 2
test "$(grep -c '^Task: conflicts' ../calls)" = 1
test "$(grep -c '^Task: remediation' ../calls)" = 1
test "$(cat feature)" = protected
test "$(git rev-parse HEAD^1)" = "$base"
test "$(git rev-parse HEAD^2)" = "$(remote main)"
test "$(cat file)" = "$(printf 'local\nconflicting')"
test "$(remote custom)" = "$base"
test "$(remote main)" = "$(git -C ../upstream rev-parse main)"
test "$(git rev-parse main)" = "$(remote main)"
test -z "$(git status --porcelain)"
base=$(git rev-parse HEAD)
local_commit=$(git commit-tree -m private 'main^{tree}' -p main)
git update-ref refs/heads/main "$local_commit"
if ./merge.sh >../log 2>&1; then exit 1; fi
grep -q 'local main could not fast-forward' ../log
test "$(git rev-parse HEAD)" = "$base"
test "$(git rev-parse main)" = "$local_commit"
echo 'Merge checks passed'
