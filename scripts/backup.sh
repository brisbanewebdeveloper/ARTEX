#!/usr/bin/env bash
# Backup the ARTEX database (and optionally the data directory) with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--keep N] [--output-dir DIR]
#
#   --with-data    also archive the bind-mounted data/ directory (worker
#                  artifacts, evidence, skills state) as a tar.gz
#   --keep N       number of db dumps to keep (default 14; data archives rotate
#                  to the same count)
#   --output-dir   where to write (default backups/, relative to the repo root)
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. Restore into an empty database:
#   gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
#     sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
set -euo pipefail
umask 077
unset TAR_OPTIONS GZIP
cd "$(dirname "$0")/.."

usage() { sed -n '2,16p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# Always keep at least the backup from this run.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

# Compose handles dotenv. Never execute it on the host. The running
# database container supplies its own account and database names.
[[ -n "$OUTPUT_DIR" && ! -L "$OUTPUT_DIR" ]] || exit 1
mkdir -p -- "$OUTPUT_DIR"
OUTPUT_DIR=$(cd -- "$OUTPUT_DIR" && pwd -P)
[[ "$OUTPUT_DIR" != / && -O "$OUTPUT_DIR" ]] || exit 1
root=$(pwd -P)
case "$OUTPUT_DIR/" in
  "$root/data/"*|"$root/keys/"*|"$root/skills/"*)
    echo "Do not store backups inside application mounts" >&2
    exit 1 ;;
esac
unsafe=$(find "$OUTPUT_DIR" -maxdepth 0 \
    \( -perm -0020 -o -perm -0002 \) -print)
if [[ -n "$unsafe" ]]; then
  echo "Backup directory must not be writable by others" >&2
  exit 1
fi
stage=$(mktemp -d "$OUTPUT_DIR/.backup.XXXXXXXX")
trap 'rm -f -- "$stage/db" "$stage/data" "$stage/error"; rmdir -- "$stage"' EXIT
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
DATA_OUT="$OUTPUT_DIR/artex-data-$TS.tar.gz"

COMPOSE_CMD=()
detect_compose() {
  local ver
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
    return 0
  elif command -v docker-compose >/dev/null 2>&1; then
    ver="$(docker-compose --version 2>/dev/null || true)"
    if [[ "$ver" =~ version[[:space:]]+v?([2-9]|[1-9][0-9]+)\. ]]; then
      COMPOSE_CMD=(docker-compose)
      return 0
    fi
  fi
  return 1
}
detect_compose || { echo "Compose v2 ('docker compose' or standalone 'docker-compose' v2) not found" >&2; exit 1; }

if ! "${COMPOSE_CMD[@]}" exec -T postgres sh -ec '
  export PGDATABASE="${POSTGRES_DB:-artex}" PGUSER="${POSTGRES_USER:-artex}"
  exec pg_dump
' | gzip > "$stage/db"; then
  echo "pg_dump failed (is the stack running?)" >&2
  exit 1
fi
gzip -t "$stage/db"
if [ "$WITH_DATA" -eq 1 ]; then
  [[ -d data && ! -L data ]] || { echo "Expected a local data directory" >&2; exit 1; }
  if ! tar -czf "$stage/data" data 2>"$stage/error"; then
    echo "Data archive failed. Check data directory access." >&2
    exit 1
  fi
fi

# Link only complete private files. Never follow a destination symlink or
# overwrite a simultaneous backup. Only prune exact timestamped filenames.
python3 -I - "$stage" "$DB_OUT" "$DATA_OUT" "$KEEP" "$WITH_DATA" <<'BACKUP'
import os, re, sys
from pathlib import Path
stage, db, data, keep, with_data = sys.argv[1:]
outputs = [("db", db, "sql.gz")]
if with_data == "1":
    outputs.append(("data", data, "tar.gz"))
for kind, target, suffix in outputs:
    os.link(Path(stage) / kind, target)
    print("Wrote", target)
for kind, target, suffix in outputs:
    pattern = re.compile(r"artex-" + kind + r"-[0-9]{8}T[0-9]{6}Z\." + re.escape(suffix))
    paths = sorted((p for p in Path(target).parent.iterdir()
                    if pattern.fullmatch(p.name) and not p.is_symlink() and p.is_file()
                    and p != Path(target)), reverse=True)
    for path in paths[int(keep)-1:]:
        path.unlink()
BACKUP
echo "backup complete ($KEEP newest kept)"
