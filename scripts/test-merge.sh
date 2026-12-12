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
cat >/dev/null
case "$RESULT" in
  pass) echo "APPROVE $(git -C candidate rev-parse HEAD)" > verdict ;;
  block) echo "BLOCK fixture" > verdict ;;
  wrong) echo "APPROVE another-commit" > verdict ;;
  missing) ;;
  error) exit 3 ;;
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
RESULT=pass
./merge.sh --push
test "$(cat file)" = incoming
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
reject 'Conflicts require'
test "$(cat file)" = local
# Exercise the interactive route with a deterministic, trusted mergetool on Linux.
if command -v script >/dev/null && [[ $(uname) == Linux ]]; then
  export GIT_CONFIG_GLOBAL="$temp/gitconfig"
  git config --global merge.tool fixture
  git config --global mergetool.fixture.cmd 'echo resolved > "$MERGED"'
  git config --global mergetool.fixture.trustExitCode true
  script -qec './merge.sh' /dev/null </dev/null
  test "$(cat file)" = resolved
  test "$(remote custom)" = "$base" # custom is local by default
fi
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
