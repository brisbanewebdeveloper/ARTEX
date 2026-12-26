#!/usr/bin/env bash
# Deployment is on hold. Keep the legacy helpers for offline regression tests.
set -euo pipefail
original_umask="$(umask)"
umask 077
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a || return 1; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

protect_secrets(){
  local path
  for path in .env config.json; do
    [ ! -L "$path" ] || die "Refusing symlink: $path"
    if [ -e "$path" ]; then
      [ -f "$path" ] || die "Expected a regular file: $path"
      [[ $(find "$path" -links 1 -print) == "$path" ]] || die "Refusing linked secret: $path"
      chmod 600 "$path"
    fi
  done
}

# ── Build identity: keep .env and the binary in step with the checkout ─────────
BUILD_VERSION="dev"
BUILD_REVISION=""

# set_env replaces KEY=... in .env (or appends it) without touching other lines.
set_env(){
  local key="$1" value="$2" tmp
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || die "Multiline settings are unsupported"
  tmp="$(mktemp .env.tmp.XXXXXXXX)"
  ARTEX_SETTING="$value" awk -v k="$key" '
    BEGIN { v=ENVIRON["ARTEX_SETTING"] }
    $0 ~ "^" k "=" { print k "=" v; found=1; next }
    { print }
    END { if (!found) print k "=" v }
  ' .env > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" .env
}

# stamp_version records the commit the image or binary is built from. Without it
# docker-compose.yml passes ARTEX_VERSION=dev and every local install reports the
# same meaningless version in the UI and the startup banner.
stamp_version(){
  if ! command -v git >/dev/null 2>&1 || ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    warn "not a git working copy: leaving ARTEX_VERSION in .env unchanged"
    return 0
  fi
  BUILD_VERSION="$(git describe --tags --always --dirty 2>/dev/null || git rev-parse --short HEAD)"
  BUILD_REVISION="$(git rev-parse HEAD 2>/dev/null || true)"
  if [ -f .env ]; then
    set_env ARTEX_VERSION "$BUILD_VERSION"
    [ -n "$BUILD_REVISION" ] && set_env ARTEX_REVISION "$BUILD_REVISION"
  fi
  ok "Build identity: ${BUILD_VERSION}${BUILD_REVISION:+ (${BUILD_REVISION:0:12})}"
}
# normalize_env rewrites a CRLF .env as LF. A Windows checkout with
# core.autocrlf=true materializes CRLF, and every value then carries a trailing
# \r: compose reports an empty required variable and PostgreSQL receives a
# password with a stray CR. One conversion keeps the rest of the script simple.
normalize_env(){
  [ -f .env ] || return 0
  grep -q $'\r' .env 2>/dev/null || return 0
  local tmp
  tmp="$(mktemp .env.tmp.XXXXXXXX)"
  sed 's/\r$//' .env > "$tmp"
  mv "$tmp" .env
  ok ".env converted from CRLF to LF"
}

# ensure_runner_token fills ARTEX_RUNNER_TOKEN in .env once. The panel and the
# runner authenticate the internal execution API with it; an empty value makes
# the panel fail closed, so the token is generated with the rest of the setup.
ensure_runner_token(){
  [ -f .env ] || return 0
  if grep -Eq "^ARTEX_RUNNER_TOKEN=([^#]*[$][(]|'[^']*[$][{])" .env; then
    set_env ARTEX_RUNNER_TOKEN "$(rand)"
    warn "ARTEX_RUNNER_TOKEN in .env held an unexpanded command or variable: it was regenerated in .env. A runner deployed elsewhere needs the new value."
    return 0
  fi
  grep -q '^ARTEX_RUNNER_TOKEN=[^[:space:]]' .env && return 0
  set_env ARTEX_RUNNER_TOKEN "$(rand)"
  ok "ARTEX_RUNNER_TOKEN generated"
}

# json_str prints $1 as a JSON string literal: backslash, double quote and the
# control characters read -r can return are escaped.
json_str(){
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"; s="${s//$'\r'/\\r}"
  printf '"%s"' "$s"
}
ask_secret(){
  local answer
  IFS= read -rs -p "$1: " answer || return 1
  printf '\n' >&2
  printf '%s' "${answer:-${2:-}}"
}

# Docker is a host prerequisite. Never install packages or grant group access here.
COMPOSE_CMD=()
detect_compose(){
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

ensure_docker(){
  local need_compose="${1:-1}"
  if command -v docker >/dev/null 2>&1; then
    if [ "$need_compose" = "0" ]; then
      ok "docker detected"; return
    fi
    if detect_compose; then
      ok "docker and ${COMPOSE_CMD[*]} detected"; return
    fi
    die "docker detected, but Compose v2 ('docker compose' plugin or standalone 'docker-compose' v2) was not found; install Docker Compose v2 and retry: https://docs.docker.com/compose/install/"
  fi
  die "Docker is missing. Have the host administrator provision it separately."
}

# The Dockerfile uses --platform=$BUILDPLATFORM, which needs BuildKit. Without the
# buildx plugin Compose only warns, falls back to the legacy builder and fails on
# the first FROM with 'failed to parse platform'.
ensure_buildx(){
  docker buildx version >/dev/null 2>&1 && return
  case "$(uname -s)" in
    Darwin) die "docker buildx not detected; the image build needs it. Docker Desktop includes it; with Homebrew's docker CLI (e.g. Colima) run 'brew install docker-buildx' and register the plugin as its caveats describe" ;;
    *)      die "docker buildx not detected; the image build needs it. Install docker-buildx-plugin (Docker's repo) or docker-buildx (distro repo) and retry" ;;
  esac
}

# resolve_docker_sock picks and validates the host Docker API socket before any
# image is built. Docker Engine uses /var/run/docker.sock; rootless Podman
# exposes the same API under XDG_RUNTIME_DIR, so a hardcoded path cannot work
# there (issue #742). DOCKER_SOCK_RESOLVED is the bind-mount source, which is
# not always the host socket (see below). persist_docker_sock records it in .env,
# and only the source side is configurable: compose mounts it at the fixed
# in-container path the runner dials.
DOCKER_DEFAULT_SOCK="/var/run/docker.sock"
DOCKER_HOST_OS="$(uname -s)"
DOCKER_SOCK_RESOLVED=""
DOCKER_ENGINE_PODMAN=0
resolve_docker_sock(){
  local sock="" engine="" ctx_host="" mount=""
  DOCKER_SOCK_RESOLVED=""
  DOCKER_ENGINE_PODMAN=0
  case "${DOCKER_HOST:-}" in
    "") ;;
    unix://*) sock="${DOCKER_HOST#unix://}" ;;
    *) die "the sandbox runner needs a local Unix Docker socket, but DOCKER_HOST=${DOCKER_HOST} cannot be mounted into a container. Unset DOCKER_HOST or point it at a unix:// socket" ;;
  esac

  # The CLI has no .Server.Engine field; the platform name is where Docker and
  # Podman identify themselves ("Docker Engine - Community", "Podman Engine").
  # Detection also runs for an explicit DOCKER_HOST so the warning below covers
  # the common Podman-compat setup.
  engine="$(docker version --format '{{.Server.Platform.Name}}' 2>/dev/null || true)"
  case "$engine" in
    *[Pp]odman*) DOCKER_ENGINE_PODMAN=1 ;;
  esac

  # Podman advertises a Docker-compatible socket; ask it where its API socket
  # actually is instead of assuming the Docker default.
  if [ "$DOCKER_ENGINE_PODMAN" = 1 ] && [ -z "$sock" ]; then
    if command -v podman >/dev/null 2>&1; then
      sock="$(podman info --format '{{.Host.RemoteSocket.Path}}' 2>/dev/null || true)"
    fi
    [ -n "$sock" ] || sock="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/podman/podman.sock"
  fi

  # Without DOCKER_HOST, the CLI talks to the endpoint of the active context:
  # rootless Docker, OrbStack, Colima, Rancher Desktop and Docker Desktop all
  # register one there. A tcp:// or ssh:// context is a remote engine whose
  # socket cannot be mounted, so refuse it rather than mounting an unrelated
  # local socket.
  if [ -z "$sock" ] && [ "$DOCKER_ENGINE_PODMAN" = 0 ] && command -v docker >/dev/null 2>&1; then
    ctx_host="$(docker context inspect --format '{{ .Endpoints.docker.Host }}' 2>/dev/null || true)"
    case "$ctx_host" in
      "") ;;
      unix://*) sock="${ctx_host#unix://}" ;;
      *) die "the active Docker context points at ${ctx_host}, which cannot be mounted into a container. Switch to a local context ('docker context use default') or set DOCKER_HOST=unix:///path/to.sock and rerun" ;;
    esac
  fi
  [ -n "$sock" ] || sock="$DOCKER_DEFAULT_SOCK"

  # $sock is the socket on this host, which the checks below validate. The
  # bind-mount source is resolved by the engine, though, and an engine that
  # runs in a VM (every Docker engine on macOS, and Docker Desktop on Linux)
  # cannot mount a host Unix socket: it mounts its own socket, which lives at
  # /var/run/docker.sock inside the VM. A native Linux engine, rootless Docker
  # or Podman included, mounts the host path itself.
  mount="$sock"
  if [ "$DOCKER_ENGINE_PODMAN" = 0 ]; then
    case "$DOCKER_HOST_OS:$sock" in
      Darwin:*|*/.docker/desktop/docker.sock) mount="$DOCKER_DEFAULT_SOCK" ;;
    esac
  fi

  # Docker Desktop on macOS publishes /var/run/docker.sock as a symlink into
  # ~/.docker/run, so follow it (test -S and find -L) instead of refusing it.
  if [ ! -S "$sock" ]; then
    die "no Docker API socket at $sock; if the engine uses another path, set DOCKER_HOST=unix:///path/to.sock and rerun (issue #742)"
  fi
  if [ ! -r "$sock" ] || [ ! -w "$sock" ]; then
    die "the Docker API socket $sock is not readable and writable by $(id -un); add that user to the engine's group or run a rootless engine"
  fi
  local unsafe_socket
  unsafe_socket=$(find -L "$sock" -maxdepth 0 -perm -0002 -print) || die "Cannot verify socket permissions"
  if [[ -n "$unsafe_socket" ]]; then
    die "the Docker API socket $sock is world-writable; run 'chmod o-w $sock' and rerun"
  fi
  # The persisted path is parsed by both dotenv and Compose.
  [[ "$mount" =~ ^/[a-zA-Z0-9_./+-]+$ ]] || die "Unsupported Docker socket path"
  DOCKER_SOCK_RESOLVED="$mount"
  DOCKER_CLIENT_SOCKET="$sock"
  if [ "$DOCKER_ENGINE_PODMAN" = 1 ]; then
    warn "Podman detected: the API socket is supported, but task networking, cgroup limits and port publishing are not verified yet (#742); run one task and report what breaks"
  fi
}

# Explicitly record the verified endpoint, including a switch back to the default.
persist_docker_sock(){
  if [ -z "$DOCKER_SOCK_RESOLVED" ] || [ ! -f .env ]; then
    return 0
  fi
  if [[ -n ${ARTEX_DOCKER_SOCK:-} && "$ARTEX_DOCKER_SOCK" != "$DOCKER_SOCK_RESOLVED" ]]; then
    die "ARTEX_DOCKER_SOCK conflicts with the verified Docker endpoint"
  fi
  set_env ARTEX_DOCKER_SOCK "$DOCKER_SOCK_RESOLVED"
  ok "Docker API socket: $DOCKER_SOCK_RESOLVED"
}

# ensure_docker_engine refuses a container engine the sandbox cannot use, before
# the four images are built, and resolves the socket the runner will mount.
ensure_docker_engine(){
  local info
  if ! info="$(docker info 2>&1)"; then
    warn "the Docker engine is not reachable:"
    printf '%s\n' "$info" | sed 's/^/      /' >&2
    die "ask the host administrator to check Docker availability and permissions"
  fi
  resolve_docker_sock
  command -v python3 >/dev/null || die "Python 3 is required to verify host mounts"
  [ -z "${DOCKER_CONTEXT:-}" ] || [ -z "${DOCKER_HOST:-}" ] || die "Conflicting Docker endpoint settings"
  local security
  security="$(docker info --format '{{range .SecurityOptions}}{{println .}}{{end}}')" || die "Cannot verify Docker security options"
  # Require the mounted endpoint itself to confirm rootless operation.
  local mounted_security=""
  if [ "$DOCKER_CLIENT_SOCKET" = "$DOCKER_SOCK_RESOLVED" ]; then
    mounted_security="$(DOCKER_CONTEXT="" docker --host "unix://$DOCKER_SOCK_RESOLVED" info \
      --format '{{range .SecurityOptions}}{{println .}}{{end}}' 2>/dev/null)" || mounted_security=""
  fi
  if grep -Fxq 'name=rootless' <<< "$security" && grep -Fxq 'name=rootless' <<< "$mounted_security"; then
    # Root in a rootless container normally maps to the daemon account.
    [ -O "$DOCKER_CLIENT_SOCKET" ] ||
      die "Rootless socket owner differs from the installer. Run from the dedicated engine account with its own checkout."
  else
    warn "Rootless mode unconfirmed. Runner access may grant full control of this host."
    [ -t 0 ] && [ "$(ask 'Accept this risk on an isolated machine? (y/n)' n)" = y ] || die "Unsafe engine access declined"
  fi
}

check_host_mounts(){
  python3 -I internal/hostguard/check-vm.py || die "Dedicated VM required"
  "${COMPOSE_CMD[@]}" --profile '*' config --format json |
    python3 -I scripts/check-host-mounts.py "$DOCKER_SOCK_RESOLVED" ||
    die "Refusing to continue with unverified Compose storage"
}

# Complete the private file before publishing it. Never overwrite a file
# created concurrently, and preserve literal dollar signs in Compose.
write_initial_env(){
  printf '%s\0%s' "$1" "$2" | python3 -I -c '
import json, os, sys, tempfile
from pathlib import Path
password, key = sys.stdin.buffer.read().decode().split(chr(0))
if not password or any(ord(c) < 32 for c in password + key):
    sys.exit("Invalid single-line Docker credentials")
values = {"POSTGRES_PASSWORD": password, "ANTHROPIC_API_KEY": key}
template = Path(".env.example")
if template.is_symlink() or not template.is_file():
    sys.exit("Invalid environment template")
with tempfile.NamedTemporaryFile(mode="w", dir=".", prefix=".env.tmp.", encoding="utf-8") as out:
    for line in template.read_text(encoding="utf-8").splitlines():
        name = line.partition("=")[0]
        if name in values:
            line = name + "=" + json.dumps(values[name], ensure_ascii=False).replace("$", "$$")
        print(line, file=out)
    out.flush()
    os.fsync(out.fileno())
    os.link(out.name, ".env")
'
}

# ── 1) All-Docker ───────────────────────────────
install_docker(){
  ensure_docker
  ensure_buildx
  ensure_docker_engine
  normalize_env
  if [ ! -f .env ]; then
    local pw key
    pw="$(ask_secret 'Postgres password (press Enter to generate randomly)' "$(rand)")"
    key="$(ask_secret 'ANTHROPIC_API_KEY (may be empty, configure later in the UI)' '')"
    write_initial_env "$pw" "$key"
    normalize_env
    ok ".env generated (POSTGRES_PASSWORD set)"
  else
    info "reusing existing .env"
  fi
  stamp_version
  ensure_runner_token
  persist_docker_sock
  check_host_mounts
  info "building the panel and the sandbox images from this checkout..."
  umask "$original_umask"
  "${COMPOSE_CMD[@]}" build artex artex-runner
  "${COMPOSE_CMD[@]}" --profile build-only build artex-worker artex-egress-proxy
  info "starting..."
  check_host_mounts
  "${COMPOSE_CMD[@]}" up -d
  ok "started → http://localhost:8787"
  info "view logs: ${COMPOSE_CMD[*]} logs -f artex"
}

# ── 2) Local build & run ──────────────────────────────
install_local(){
  echo "Database setup:"
  echo "  1) Connect to an existing PostgreSQL"
  echo "  2) Start a PostgreSQL with Docker (requires docker)"
  case "$(ask 'Choose' 1)" in
    2)
      ensure_docker 0
      local pw; pw="$(ask_secret 'Postgres password (press Enter for random)' "$(rand)")"
      POSTGRES_PASSWORD="$pw" docker run -d --name artex-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD -e POSTGRES_DB=artex \
        -v artex-pg:/var/lib/postgresql/data postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=artex DB_PASS="$pw" DB_NAME=artex DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      DB_PORT="$(ask 'Port' 5432)"
      DB_USER="$(ask 'User' artex)"
      DB_PASS="$(ask_secret 'Password' '')"
      DB_NAME="$(ask 'Database name' artex)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # generate config.json (string values JSON-escaped: a password may contain " or \)
  case "$DB_PORT" in (*[!0-9]*|'') die "port must be a number: $DB_PORT" ;; esac
  cat > config.json <<JSON
{
  "database": {
    "host": $(json_str "$DB_HOST"),
    "port": ${DB_PORT},
    "user": $(json_str "$DB_USER"),
    "password": $(json_str "$DB_PASS"),
    "dbname": $(json_str "$DB_NAME"),
    "sslmode": $(json_str "$DB_SSL")
  }
}
JSON
  # config.json carries the database password: never leave it group/world readable.
  chmod 600 config.json
  ok "config.json generated (mode 0600)"

  # go environment check
  command -v go >/dev/null 2>&1 || die "Go not detected; please install Go (>=1.26) first: https://go.dev/dl/"
  ok "Go: $(go version)"
  stamp_version
  LDFLAGS="-X main.version=${BUILD_VERSION}"
  [ -n "${BUILD_REVISION}" ] && LDFLAGS="${LDFLAGS} -X main.revision=${BUILD_REVISION}"

  # embedding the frontend requires node to produce the static assets
  umask "$original_umask"
  if command -v npm >/dev/null 2>&1; then
    info "building frontend static assets..."
    ( cd web && npm ci --ignore-scripts && npm run build:static )
    rm -rf server/webui/dist && mkdir -p server/webui && cp -R web/out server/webui/dist
    info "compiling embedded single binary..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "${LDFLAGS}" -o artex ./cmd/artex
  else
    warn "npm not detected: building a backend WITHOUT the embedded frontend (run npm run dev separately for the frontend)"
    CGO_ENABLED=0 go build -ldflags "${LDFLAGS}" -o artex ./cmd/artex
  fi
  ok "build complete → ./artex"

  info "starting... (Ctrl-C to exit)"
  ./artex
}

echo "=============================="
# VM approval alone cannot release the hold. Stop before any menu, Git,
# credentials, engine discovery, dependency installation or build.
echo "Deployment blocked pending security review. See docs/merge-review.md." >&2
python3 -I internal/hostguard/check-vm.py || die "Dedicated VM required"
exit 1
