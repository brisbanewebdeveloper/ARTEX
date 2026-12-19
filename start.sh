#!/bin/sh
# Native launcher and local image entrypoint. An approved VM is insufficient
# to release the deployment hold. Never start ARTEX or retry in a loop.
set -u

cd "$(dirname "$0")" || exit 1

echo "Deployment blocked pending security review. See docs/merge-review.md." >&2

# Host installs verify the guest. The panel image gets a read-only
# administrator marker mounted by Compose from the Docker engine host.
if [ -f ./internal/hostguard/check-vm.py ]; then
  python3 -I ./internal/hostguard/check-vm.py || exit 1
elif [ ! -f /run/artex-isolated-vm ] ||
     [ "$(cat /run/artex-isolated-vm)" != "ARTEX dedicated isolated VM v1" ]; then
  echo "Missing dedicated VM approval. See INSTALL.md." >&2
  exit 1
fi

exit 1
