> **Deployment is blocked on `custom`, including educational use.** The installer, updater and local entrypoint refuse to launch even with VM approval. The Compose files and Helm chart are for [offline review](docs/merge-review.md#deployment-hold) only. Do not apply them to existing projects. All workloads request zero replicas, so applying these files could stop services or remove permissions. No migration is provided.

# Install ARTEX

Use the [offline checks](README.md#quick-start) to review this revision. The Compose application services have no network access, engine socket or writable project storage. Existing installations, keys and databases stay in place. No data is copied into new volumes. Do not supply credentials, issue approval or change permissions to try to start the held configuration.

## Dedicated VM

This branch requires a dedicated, isolated Linux guest. The guest, its
container engine and all attached storage must be considered disposable.
Code with engine API access can control that engine. Firewall changes
affect the guest. A VM does not protect secrets stored inside it.

Before approval, an administrator must verify isolation outside the guest.

- Keep other workloads, shared folders, host devices, container sockets,
  SSH agents and personal credentials off the VM. Use a guest-local disk.
- Restrict routes and network access at the hypervisor or network boundary.
  Keep management services, cloud metadata and unrelated systems inaccessible.
- Verify that the guest has its own engine. A Docker context pointing to a
  workstation or shared daemon defeats the boundary.
- Do not copy an approval into an image or snapshot intended for another
  environment. Reassess the guest after changes to storage or networking.

The approval is a root-owned regular file at `/etc/artex/isolated-vm`,
mode `0444`, containing exactly `ARTEX dedicated isolated VM v1` followed
by one newline. Its parent directories must be root-owned and must not
permit group or public writes. Only the guest administrator should create
it after verifying the boundary. No installer or test creates it.

The host check requires `/usr/bin/python3` and `/usr/bin/systemd-detect-virt`.
It refuses containers, unrecognized guests and common shared filesystems.
Run `python3 -I internal/hostguard/check-vm.py` to check the policy without
starting services. A passing result does not attest to hypervisor settings.

The VM requirement remains in force. The installer, updater and supervisor stop even after a successful guest check. The approval mount must be read-only and must never create its source. Direct Compose commands, older binaries and upstream images are outside the script hold. They cannot establish isolation or authorize deployment.

The Helm chart sets the panel, runner and bundled PostgreSQL to zero replicas.
It creates no RBAC grants and disables automatic service account token mounts.
For static review it requires a non-default namespace and forbids image pulls.
The panel and runner refuse initialization. The database uses a review identity
incompatible with existing UID 70 storage. **Do not install or upgrade the chart.**
Even at zero replicas it defines cluster-wide resources. See the
[Helm review limits](docs/merge-review.md#deployment-hold).

Any future live Kubernetes verification requires a cluster dedicated to this guest boundary.
The chart requires the administrator-controlled node label
`artex.node-restriction.kubernetes.io/isolated-vm` with value `true` and
a separate `artex-vm-approval` ConfigMap whose `approval` key has the
same exact contents as the guest approval. The chart never issues either.
Require NodeRestriction and restrict approval writes to administrators.
A label and ConfigMap are administrative controls, not hypervisor proof.

<details>
<summary>Historical setup and troubleshooting only. Do not apply these instructions to the held branch.</summary>

## Requirements

**Existing Docker installations** must set `ARTEX_DOCKER_SOCK` in their
private `.env` before using direct Compose commands, including backup and
restore. Select the socket of a dedicated engine. The installer and updater
record the verified path automatically, even on the default Docker context.
The GHCR configuration pins the four default release images by digest.
Explicit image or tag overrides take responsibility for their own provenance.


The Docker paths in `install.sh` and `update.sh` require Python 3.8+ and
Compose v2 with JSON configuration output. The scripts check the resolved
mounts before building and again before starting services. Direct Compose
commands bypass these checks. Keep the checkout and its parent directories
under trusted ownership. The scripts reject symlinks, unexpected writable
bind sources and group or public write access at the checked mount roots.
Fresh data and key directories start with owner-only permissions. Existing
directories retain their permissions. Review any rejected custom storage
layouts before proceeding.

Use a dedicated account on an isolated VM. Run the rootless engine,
checkout, installer and updater under that same account. A rootless socket
owned by another account stops installation or update. Do not loosen
directory permissions to work around ownership errors. The runner has
a read-only root filesystem and retains writable task and audit mounts.
Extra worker roots must also have matching read-only identity mounts.
Use only dedicated directories without secrets, devices or other sockets.
The optional egress overlay can still modify the host firewall. The
installer and updater reject additional services, host networking outside
the egress guard, and unconfined security settings. They also restrict
runner environment overrides to `ARTEX_*` and the approved `DOCKER_SOCK`.
The firewall guard accepts only its documented settings and requires the
reviewed IPv4 bridge and gateway from the egress overlay. If IPv6 is enabled,
the guard requires a matching explicit IPv6 subnet of /64 or narrower.
Custom Compose overlays
need their own review before use.

When Docker cannot confirm rootless mode, unattended runs stop and interactive
runs require explicit acceptance of the host risk. Even a read-only socket
mount allows API requests that control the daemon. Anyone controlling the
runner can affect other workloads on that engine and files the daemon can
access. These checks cannot contain a compromised daemon or prevent concurrent
changes to the host filesystem.

- Docker Engine with the Compose v2 plugin and the buildx plugin. Docker Desktop includes both.
  The checkout build stops at `failed to parse platform` when buildx is missing.
- Rootless Podman works for the container engine when its API socket is reachable as a Unix socket.
  The runner always dials `/var/run/docker.sock` inside its container, and Compose mounts the host
  side from `ARTEX_DOCKER_SOCK`; `install.sh` and `update.sh` resolve a rootless Podman socket
  (`podman info`), validate it, and write it to `.env`. Set `ARTEX_DOCKER_SOCK` yourself for any other
  engine path. Task networking, cgroup limits and port publishing under rootless Podman are not
  verified yet (#742), so the scripts still warn rather than claiming full support.
- PostgreSQL 16 is started by the Compose files. A local binary or a standalone container needs an
  existing database.
- An Anthropic or OpenAI compatible API key for exploration. It can be set in `.env` or later in
  **System, LLM**.
- Ports 8787 (console) and 8788 (recording proxy) free on the host.

## Option 1: one-click script, recommended

```bash
git clone --branch custom https://github.com/brisbanewebdeveloper/ARTEX.git
cd ARTEX
./install.sh
```

Choose **1) all-Docker**. The script creates `.env`, starts the stack and prints the URL. Docker must already be installed. The installer leaves system packages and group memberships alone.

Open <http://localhost:8787>. On the first visit, `/setup` asks for the one-time setup token printed
at startup:

```bash
docker compose logs artex | grep "Setup token"
```

## Option 2: Docker Compose manual

```bash
git clone --branch custom https://github.com/brisbanewebdeveloper/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, optionally an LLM key
# set ARTEX_RUNNER_TOKEN and ARTEX_DOCKER_SOCK before using Compose
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

The two build commands are both needed: `artex-worker` and `artex-egress-proxy` are build-only
services the runner instantiates per task, and a plain `docker compose up -d --build` skips them
(the first task then fails with `No such image: artex-egress-proxy:local`, #900).

Open <http://localhost:8787>, paste the setup token, then choose the console password.

Check the stack:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` answers `{"ok":true}` without a session. `docker compose port` should show
`127.0.0.1:8787`.

### Docker Desktop on Windows and macOS

Docker Desktop serves host bind mounts in a way that defeats the agent isolation self-test, so the
`artex` container can restart in a loop with `self-test failed`. Layer the named-volume file:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Use the same `-f` pair for later commands (`logs`, `up -d artex`, `down`). Docker Engine inside WSL2
with the repository under `/mnt/c` has the same problem: use the overlay or move the checkout to the
WSL2 native filesystem. See the README section
[Docker Desktop on Windows and macOS](README.md#docker-desktop-on-windows-and-macos) for the
migration of an existing `keys` and `data` directory.

### Access from another machine

The console binds `127.0.0.1` by default. To reach it from Windows when ARTEX runs in WSL, from a
remote server, or from another host, either keep the loopback binding and use a tunnel:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

then open <http://localhost:8787> on your machine, or expose it deliberately:

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

Only expose it behind a firewall or a reverse proxy. The setup token protects the first-run claim,
not the console afterwards.

## Other installation paths

- Prebuilt binaries and release archives: see [Installation](README.md#installation) options 3 and 5.
- Build the binary from source: see option 4 in the same section.
- Prebuilt GHCR images: `0.7.1` and later are published and pull anonymously; see
  [Compose stack from the prebuilt image](README.md#compose-stack-from-the-prebuilt-image).

## Troubleshooting

### `http://localhost:8787` does not answer

1. `docker compose ps` must show `postgres` and `artex` as running, not restarting.
2. `docker compose port artex 8787` must show a mapping. If it prints nothing, you started the wrong
   Compose file or an override removed the ports.
3. `curl -sS http://127.0.0.1:8787/api/health` on the Docker host. If it returns `{"ok":true}`, ARTEX
   is up and the problem is networking or the browser.
4. Read the startup log: `docker compose logs --tail=120 artex`. Do not share the setup token.
5. If the browser is not on the Docker host, see [Access from another machine](#access-from-another-machine).

### The `artex` container restarts in a loop

Look for `self-test failed` or `crash` in the logs. On Docker Desktop, or with Docker Engine inside
WSL2 on `/mnt/c`, use the [Desktop overlay](#docker-desktop-on-windows-and-macos). On native Linux,
check that `./data`, `./keys` and `./skills` are on a filesystem that enforces POSIX ownership, not a
Windows or 9p mount.

### SELinux denies access to `./data`, `./keys` or `./skills`

On Fedora, RHEL, Rocky or Alma with SELinux enforcing, a bind mount needs a label. Layer the opt-in
overlay, which applies private `:Z` labels so only the ARTEX container can read the keys:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Do not add `:z` to the base file: a shared label lets other containers on the host read the
encryption keys.

### `docker buildx version` fails

Install the buildx plugin:

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS with Colima: `brew install docker-buildx`

### `fork/exec /usr/bin/bash: no such file or directory`

The agent Bash tool starts `bash` before running your command, so your command never ran. This is a
host or image problem, not a command error. Inside the container or on the host:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

Install bash if it is missing (`apt-get install -y bash` on Debian/Ubuntu, `apk add bash` on Alpine).
If only `/bin/bash` exists, create the expected path with `ln -s /bin/bash /usr/bin/bash` as root, or
use the official Docker image, which includes bash. Restart ARTEX after the fix.

### The top right says `dev`

`dev` means the build carried no version stamp, not a different branch. A checkout built through
`install.sh` or `update.sh` on current main stamps `ARTEX_VERSION` from `git describe` and
`ARTEX_REVISION` from `git rev-parse HEAD`. To identify an older local build, run `git describe
--tags --always --dirty` or `git rev-parse HEAD` in the checkout it was built from. If the checkout is
gone, the image ID and build date are the only remaining identifiers.

### Port 8787 or 8788 is already allocated

Stop the process using the port (`ss -ltnp | grep 8787`) or change the host side of the mapping in
`docker-compose.yml`. The container side stays 8787.

### I lost the setup token

The token is printed at startup. Read it again from the current container log:

```bash
docker compose logs artex | grep -i "setup token"
```

If the first-run setup is already complete, use the console password instead. Restarting the stack
does not reset an existing password.

### The GHCR image cannot be pulled

`ghcr.io/baarai/artex:0.7.1` pulls without GHCR credentials. A `denied` error means the tag is
misspelled or predates the first publish: set `ARTEX_IMAGE_TAG` to a published tag (`0.7.1` or
`latest`), or use the checkout build in [Option 2](#option-2-docker-compose-manual).

## Update and back up

Use a dedicated, disposable VM. The runner has access to the Docker socket,
which can grant control of the host with a rootful daemon. Keep personal
credentials and unrelated workloads off that VM. The panel can write to
the mounted data, keys and skills directories.

Review changes before updating, including the updater itself. Run the trusted
copy of `./update.sh` from the existing checkout. Declining the fetch rebuilds
local files. For a remote update, obtain the approved full commit ID independently
and check that the configured upstream is the intended branch. The updater
rejects a mismatch or divergent history. A manual pull bypasses this check.
The scripts restrict existing regular `.env` and `config.json` files to their
owner and reject symbolic links for those files.

Take a VM snapshot before updating or applying database migrations.
Back up PostgreSQL, `./data` and `./keys`: see [Backups](README.md#backups). A database
dump without `keys/secret.key` cannot restore the encrypted secrets.

</details>

## Getting help

Open an installation issue with your OS, Docker setup, installation method, `docker compose ps`,
the exact error and the last 120 log lines. Remove the setup token, passwords, API keys and target
data first. The issue form asks for these fields.


## Private backups and key rotation

Use Python 3 for backups and rotations. Backups use account settings in
the running PostgreSQL container. Keep the output directory private and
outside the data directory. For password reset with a DSN, use the
`ARTEX_PG_DSN` environment variable and install Python 3 and libpq.
Supplying credentials as command arguments exposes them in process lists.

Stop the service and take a verified backup before key rotation. For an
existing encryption key, supply the database DSN. Use `--files-only` only
when no stored ciphertext depends on the old key. If rotation stops with
`keys/.rotation.pending`, leave the service stopped. Preserve the pending
directory and installed keys together. Determine which key matches the
database transaction before restoring or completing the rotation. Each
file is renamed atomically, but database and filesystem changes cannot
commit in a single transaction.
