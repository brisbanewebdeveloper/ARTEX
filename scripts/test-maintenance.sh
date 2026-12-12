#!/usr/bin/env bash
# Run only copied maintenance scripts with local fixtures and stand-in clients.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work"/{bin,scripts,data}
cp scripts/{psql-private.py,backup.sh,rotate-secrets.sh} "$work/scripts/"
cp reset-password.sh "$work/"
cd "$work"
export PATH="$work/bin:$PATH"
unset PGDATABASE PGPASSWORD POSTGRES_PASSWORD ARTEX_PG_DSN ARTEX_JWT_KEY_DIR
printf '%s\n' 'touch UNEXPECTED' >.env
cat >bin/docker <<'MOCK'
#!/bin/bash
set -eu
if [[ "$*" == "compose version" ]]; then exit 0; fi
while [[ $1 != sh ]]; do shift; done
export POSTGRES_USER=fixture POSTGRES_DB=sample
exec "$@"
MOCK
cat >bin/pg_dump <<'MOCK'
#!/bin/bash
set -eu
[[ $PGUSER == fixture && $PGDATABASE == sample ]]
echo dump
MOCK
cat >bin/psql <<'MOCK'
#!/bin/bash
set -eu
[[ $PGUSER == fixture && $PGDATABASE == sample && $* == *-X* ]]
if [[ -n ${EXPECTED:-} ]]; then
  [[ $PGPASSWORD == "$EXPECTED" && $* != *"$EXPECTED"* && -z ${ARTEX_PG_DSN:-} ]]
fi
cat >/dev/null
MOCK
chmod +x bin/*
mkdir backups
touch backups/artex-db-20000101T000000Z.sql.gz backups/artex-db-manual.sql.gz
bash scripts/backup.sh --with-data --keep 1
test ! -e backups/artex-db-20000101T000000Z.sql.gz
test -f backups/artex-db-manual.sql.gz
test "$(gzip -dc backups/artex-db-2*.sql.gz)" = dump
test -z "$(find backups -name '*Z.*' ! -perm 0600)"
if bash scripts/backup.sh --output-dir data; then exit 1; fi
ln -s backups other
if bash scripts/backup.sh --output-dir other; then exit 1; fi
bash reset-password.sh -m docker --exec compose -y -p 'temporary input'
test ! -e UNEXPECTED
export EXPECTED="test-$$"
ARTEX_PG_DSN="postgresql://fixture:$EXPECTED@localhost/sample" bash reset-password.sh -m local -p 'temporary input' -y >log 2>&1
if grep -Fq "$EXPECTED" log; then exit 1; fi
bash scripts/rotate-secrets.sh --files-only
cp keys/secret.key before
if bash scripts/rotate-secrets.sh; then exit 1; fi
if ARTEX_BIN=/bin/false ARTEX_PG_DSN=fixture bash scripts/rotate-secrets.sh; then exit 1; fi
cmp before keys/secret.key
cmp before keys/.rotation.pending/secret.old
test -s keys/.rotation.pending/secret.new
if bash scripts/rotate-secrets.sh --files-only; then exit 1; fi
mkdir otherkeys
ln -s ../before otherkeys/secret.key
if bash scripts/rotate-secrets.sh --key-dir otherkeys --files-only; then exit 1; fi
cmp before keys/secret.key
echo 'Maintenance checks passed'
