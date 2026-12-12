#!/usr/bin/env bash
# Only exercise the file and Git guards in disposable local repositories.
set -euo pipefail
cd "$(dirname "$0")/.."
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file
export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@example.invalid

for script in install.sh update.sh; do
  bash -n "$script"
  sed '/^echo "====/,$d' "$script" > "$scratch/functions"
  if [[ "$script" == install.sh ]]; then
    cp .env.example "$scratch/"
    (
      cd "$scratch"
      bash -c 'source ./functions; write_initial_env "$1" "$2"' _ 'a$HOME #literal' 'q"uote'
      test "$(find .env -perm 0600)" = .env
      grep -Fxq 'POSTGRES_PASSWORD="a$$HOME #literal"' .env
      if bash -c 'source ./functions; write_initial_env another value' 2>/dev/null; then exit 1; fi
      grep -Fxq 'POSTGRES_PASSWORD="a$$HOME #literal"' .env
    )
  fi
  (
    cd "$scratch"
    bash -c 'source ./functions; printf "K=old\r\n" > .env; touch config.json
      chmod 644 config.json .env
      protect_secrets; normalize_env; set_env K "a\\b&c"
      test "$(cat .env)" = "K=a\b&c"'
    test -z "$(find .env config.json ! -perm 0600)"
    for path in .env config.json; do
      mv "$path" original
      ln -s original "$path"
      if bash -c 'source ./functions; protect_secrets'; then exit 1; fi
      mv -f original "$path"
      ln "$path" alias
      if bash -c 'source ./functions; protect_secrets'; then exit 1; fi
      unlink alias
    done
  )
done

# The final functions file contains the updater, without its main menu.
cd "$scratch"
git init -q -b custom upstream
echo first > upstream/file
git -C upstream add file
git -C upstream commit -qm first
git clone -q upstream checkout
cd checkout
before="$(git rev-parse HEAD)"
echo second > ../upstream/file
git -C ../upstream commit -qam second
approved="$(git -C ../upstream rev-parse HEAD)"
sync_test(){ bash -c 'source ../functions; sync_repo'; }
refuse(){
  if sync_test; then echo 'Unexpected approval' >&2; exit 1; fi
  test "$(git rev-parse HEAD)" = "$before"
}
sync_test <<< ""
test "$(git rev-parse HEAD)" = "$before"
refuse < /dev/null
refuse <<< $'y\n123'
refuse <<< $'y\n'"$before"
touch unexpected
refuse <<< $'y\n'"$approved"
mv unexpected ../unexpected
echo dirty > file
refuse <<< $'y\n'"$approved"
echo first > file
sync_test <<< $'y\n'"$approved"
test "$(git rev-parse HEAD)" = "$approved"
test "$(git branch --show-current)" = custom
git commit -q --allow-empty -m local
before="$(git rev-parse HEAD)"
git -C ../upstream commit -q --allow-empty -m divergent
approved="$(git -C ../upstream rev-parse HEAD)"
refuse <<< $'y\n'"$approved"
echo 'Host safety checks passed'
