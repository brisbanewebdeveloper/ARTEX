#!/usr/bin/env bash
# Exercise the actual entrypoint with no real application or VM approval.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp "$(dirname "$0")/../start.sh" "$tmp/start.sh"
mkdir -p "$tmp/internal/hostguard"
cat > "$tmp/artex" <<'FAKE'
#!/bin/sh
touch invoked
exit 0
FAKE
chmod +x "$tmp/artex"

for vm_result in 1 0; do
  printf 'from pathlib import Path\nPath("checked.%s").touch()\nraise SystemExit(%s)\n' \
    "$vm_result" "$vm_result" > "$tmp/internal/hostguard/check-vm.py"
  if "${SH:-sh}" "$tmp/start.sh" --fixture > "$tmp/output" 2>&1; then
    echo "Unexpected successful start with VM result $vm_result" >&2
    exit 1
  fi
  test -e "$tmp/checked.$vm_result"
  test ! -e "$tmp/invoked"
  grep -Fq "Deployment blocked" "$tmp/output"
done
echo "PASS: supervisor launch blocked with and without VM approval"
