#!/bin/sh
# tikontrol on a home server (Linux with Docker or Podman): install, update, back up, restore, remove.
#
#   sh selfhost.sh            install or start, then print the link and the setup token
#   sh selfhost.sh update     pull the newest image and restart (settings stay)
#   sh selfhost.sh backup     write backups/tikontrol-<date>.tar.gz (holds the encryption key: keep it private)
#   sh selfhost.sh restore F  put a backup back (stops tikontrol while it does)
#   sh selfhost.sh logs       follow the log
#   sh selfhost.sh uninstall  stop and remove the container; asks before deleting the data
#
# Settings live in .env next to this script's compose.yaml (TIK_DIR, default ~/tikontrol). It changes nothing on
# the router: the setup page in the browser does that, after you sign in with your MikroTik admin account.
set -eu

DIR=${TIK_DIR:-"$HOME/tikontrol"}
VOLUME=tikontrol-data
HELPER=${TIK_HELPER_IMAGE:-alpine:3}

say() { printf '%s\n' "$*"; }
die() { printf 'tikontrol: %s\n' "$*" >&2; exit 1; }
ipv4() { printf '%s' "$1" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$'; }
private4() { ipv4 "$1" && printf '%s' "$1" | grep -Eq '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'; }

# docker compose, podman compose or the old docker-compose, whichever is here
engine() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then E=docker; C="docker compose"
  elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then E=podman; C="podman compose"
  elif command -v docker-compose >/dev/null 2>&1; then E=docker; C=docker-compose
  else die "needs Docker with the compose plugin (https://docs.docker.com/engine/install/) or Podman with podman-compose"
  fi
}

compose_file() {
  cat <<'EOF'
# tikontrol on a home server: `docker compose up -d` (or `podman compose up -d`), then open https://<this host>:8443.
# deploy/selfhost.sh writes this file, fills in .env and prints the setup link; see docs/DEPLOY.md.
# Keep this file and the copy inside deploy/selfhost.sh the same (tests/selfhost.test.ts checks it).
name: tikontrol
services:
  tikontrol:
    image: ${TIK_IMAGE:-ghcr.io/matejma2ur/tikontrol:latest}
    restart: unless-stopped
    # one static binary as user 65532: no shell, no root, nothing it may write but /data
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 64m
    pids_limit: 64
    ports:
      # only on your LAN: never forward this port on the internet router (use WireGuard or Back To Home)
      - "${TIK_BIND:-0.0.0.0}:${TIK_PORT:-8443}:8443"
    environment:
      # the MikroTik router's address (optionally host:port of API-SSL); empty: type it in on the setup page
      TIK_ROUTER: ${TIK_ROUTER:-}
      # the address you open in the browser, so the HTTPS certificate fits it (a private IPv4 or a .lan name)
      TIK_TLS_NAMES: ${TIK_TLS_NAMES:-}
      TIK_POLL: ${TIK_POLL:-30}
    volumes:
      - data:/data
volumes:
  data:
    # the same volume as the plain `docker run` in docs/DEPLOY.md, so switching keeps your setup
    name: tikontrol-data
EOF
}

# this host's default gateway (usually the MikroTik) and its own LAN address towards it
detect() {
  GW=$(ip -4 route show default 2>/dev/null | awk '/^default/ { for (i = 1; i < NF; i++) if ($i == "via") { print $(i + 1); exit } }')
  ipv4 "${GW:-x}" || GW=
  LAN=
  [ -n "$GW" ] && LAN=$(ip -4 route get "$GW" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')
  private4 "${LAN:-x}" || LAN=
  # no default route (or not via the LAN): the host's first private address
  if [ -z "$LAN" ]; then for a in $(hostname -I 2>/dev/null); do private4 "$a" && { LAN=$a; break; }; done; fi
  return 0
}

ask() { # ask "question" default -> REPLY (default when not interactive)
  REPLY=$2
  if [ -t 0 ]; then printf '%s [%s]: ' "$1" "$2"; read -r a || a=; [ -n "$a" ] && REPLY=$a; fi
  return 0
}

install() {
  mkdir -p "$DIR" && cd "$DIR"
  compose_file > compose.yaml
  if [ ! -f .env ]; then
    detect
    ask "MikroTik router address (its API-SSL answers on port 8729)" "${TIK_ROUTER:-$GW}"; router=$REPLY
    case $router in *[!A-Za-z0-9.:-]*) die "router address: letters, digits, dots, dashes and :port only" ;; esac
    ask "Address you will open tikontrol at (this host)" "${TIK_TLS_NAMES:-$LAN}"; names=$REPLY
    case $names in *[!A-Za-z0-9.,-]*) die "address: a private IPv4 address or a .lan name" ;; esac
    umask 077
    { say "# tikontrol settings, read by compose.yaml (docs/DEPLOY.md lists them all)"
      say "TIK_ROUTER=$router"
      say "TIK_TLS_NAMES=$names"
      say "TIK_PORT=${TIK_PORT:-8443}"
      say "TIK_BIND=${TIK_BIND:-0.0.0.0}"
      [ -n "${TIK_IMAGE:-}" ] && say "TIK_IMAGE=$TIK_IMAGE"
      :; } > .env
  fi
  $C pull || say "Couldn't download the image; using the copy already on this host."
  $C up -d
  # the first lines of the log: certificate and CA fingerprints, and the setup token on a first start
  i=0; while [ $i -lt 20 ] && ! $C logs tikontrol 2>/dev/null | grep -q 'HTTPS on'; do sleep 1; i=$((i + 1)); done
  host=$(sed -n 's/^TIK_TLS_NAMES=\([^,]*\).*/\1/p' .env); port=$(sed -n 's/^TIK_PORT=//p' .env)
  say ""
  say "tikontrol is running. Open https://${host:-<this host>}:${port:-8443} on this network."
  $C logs tikontrol 2>/dev/null | grep -E 'SHA-256|setup token' | sed 's/^[^|]*| //' || true
  say ""
  say "Sign in with your MikroTik admin account: tikontrol makes its own read-only user on the router and never"
  say "stores your password. Compare the router certificate SHA-256 the page shows before you connect."
  say "Trust the local CA once per device (Settings -> System) to get rid of the browser warning."
  say "Settings: $DIR/.env   Update: sh selfhost.sh update   Backup: sh selfhost.sh backup"
}

backup() {
  mkdir -p "$DIR/backups"
  f="tikontrol-$(date +%Y%m%d-%H%M%S).tar.gz"
  # the image has no shell or tar, so a small helper image reads the volume (read-only)
  $E run --rm -v "$VOLUME:/data:ro" -v "$DIR/backups:/out" "$HELPER" tar -czf "/out/$f" -C /data .
  chmod 600 "$DIR/backups/$f" 2>/dev/null || true
  say "Backup: $DIR/backups/$f"
  say "It holds the key that decrypts the stored router password: keep it as private as the router's admin password."
}

restore() {
  [ -f "${1:-}" ] || die "restore needs a backup file made by: sh selfhost.sh backup"
  src=$(cd "$(dirname "$1")" && pwd); file=$(basename "$1")
  case $file in *[!A-Za-z0-9._-]*) die "backup file name: letters, digits, . _ - only" ;; esac
  cd "$DIR"
  $C stop
  $E run --rm -v "$VOLUME:/data" -v "$src:/in:ro" "$HELPER" sh -c 'find /data -mindepth 1 -delete && tar -xzf "/in/$1" -C /data && chown -R 65532:65532 /data' sh "$file"
  $C up -d
  say "Restored $file."
}

uninstall() {
  cd "$DIR"
  $C down
  ask "Also delete tikontrol's data (settings, history, the encryption key)? Type yes to delete" "no"
  if [ "$REPLY" = yes ]; then $E volume rm "$VOLUME" && say "Data deleted."; else say "Data kept in the volume $VOLUME."; fi
  say "On the router, remove the tikontrol-read user and group (comment \"tik: tikontrol\") if you no longer need them."
}

engine
case ${1:-install} in
  install|start) install ;;
  update) cd "$DIR" && { $C pull || say "Couldn't download a newer image."; } && $C up -d && say "Up to date." ;;
  backup) backup ;;
  restore) restore "${2:-}" ;;
  logs) cd "$DIR" && $C logs -f tikontrol ;;
  uninstall) uninstall ;;
  *) die "unknown command: $1 (install, update, backup, restore, logs, uninstall)" ;;
esac
