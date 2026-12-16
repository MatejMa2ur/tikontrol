#!/bin/sh
# tikontrol on a home server (Linux with Docker or Podman): install, update, back up, restore, remove.
#
#   sh selfhost.sh            install or start, then print the link and the setup token
#   sh selfhost.sh update     pull the newest image and restart (settings stay)
#   sh selfhost.sh backup     write backups/tikontrol-<date>.tar.gz (holds the encryption key: keep it private)
#   sh selfhost.sh restore F  check a backup, back up the current data, then put F back (tikontrol restarts)
#   sh selfhost.sh logs       follow the log
#   sh selfhost.sh uninstall  stop and remove the container; asks before deleting the data
#
# Settings live in .env next to this script's compose.yaml (TIK_DIR, default ~/tikontrol). It changes nothing on
# the router: the setup page in the browser does that, after you sign in with your MikroTik admin account.
set -eu
umask 077 # .env and backups hold settings and key material: this user only

DIR=${TIK_DIR:-"$HOME/tikontrol"}
VOLUME=tikontrol-data
# backups need tar, which tikontrol's image doesn't have: a small, pinned helper image, run as tikontrol's own user
# with no network and no capabilities
HELPER=${TIK_HELPER_IMAGE:-alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e}

say() { printf '%s\n' "$*"; }
helper() { $E run --rm --user 65532:65532 --network none --cap-drop ALL --security-opt no-new-privileges "$@"; }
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
    user: "65532:65532"
    # one static binary as user 65532: no shell, no root, nothing it may write but /data
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 64m
    pids_limit: 64
    ports:
      # TIK_BIND: this host's LAN address (selfhost.sh sets it); never forward this port on the internet router
      - "${TIK_BIND:-127.0.0.1}:${TIK_PORT:-8443}:8443"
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
  # macOS (Docker Desktop) has no `ip`: ask `route` and `ipconfig` instead
  if [ -z "$GW" ] && command -v route >/dev/null 2>&1; then
    GW=$(route -n get default 2>/dev/null | awk '/gateway:/ { print $2; exit }'); ipv4 "${GW:-x}" || GW=
  fi
  if [ -z "$LAN" ] && command -v ipconfig >/dev/null 2>&1; then
    for i in en0 en1 en2; do a=$(ipconfig getifaddr "$i" 2>/dev/null) && private4 "$a" && { LAN=$a; break; }; done
  fi
  # no default route (or not via the LAN): the host's first private address
  # (not a container bridge such as docker0, br-*, podman* or cni*, which the browser can't reach)
  if [ -z "$LAN" ] && command -v ip >/dev/null 2>&1; then
    for a in $(ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|podman|cni|virbr|lxc)/ { sub(/\/.*/, "", $4); print $4 }'); do
      private4 "$a" && { LAN=$a; break; }
    done
  elif [ -z "$LAN" ]; then
    # every Docker or Podman network's gateway is an address of this host the browser can't reach
    bridges=" $($E network ls -q 2>/dev/null | xargs $E network inspect -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null | tr '\n' ' ') 172.17.0.1 "
    for a in $(hostname -I 2>/dev/null); do case $bridges in *" $a "*) continue ;; esac; private4 "$a" && { LAN=$a; break; }; done
  fi
  [ -n "$GW" ] || say "Couldn't find the router (default gateway): type its address, or leave it empty to type it on the setup page."
  [ -n "$LAN" ] || say "Couldn't find this host's LAN address: type the address you will open tikontrol at."
  return 0
}

ask() { # ask "question" default -> REPLY (default when not interactive)
  REPLY=$2
  if [ -t 0 ]; then printf '%s [%s]: ' "$1" "$2"; read -r a || a=; [ -n "$a" ] && REPLY=$a; fi
  return 0
}

install() {
  case $DIR in *:*) die "TIK_DIR can't contain ':' (Docker volume syntax)" ;; esac
  mkdir -p "$DIR" && cd "$DIR"
  compose_file > compose.yaml # rewritten on every install: put your own settings in .env, not here
  if [ ! -f .env ]; then
    detect
    ask "MikroTik router address (its API-SSL answers on port 8729)" "${TIK_ROUTER:-$GW}"; router=$REPLY
    case $router in *[!A-Za-z0-9.:-]*) die "router address: letters, digits, dots, dashes and :port only" ;; esac
    ask "Address you will open tikontrol at (this host)" "${TIK_TLS_NAMES:-$LAN}"; names=$REPLY
    case $names in *[!A-Za-z0-9.,-]*) die "address: a private IPv4 address or a .lan name" ;; esac
    # publish the port on the LAN address only: a host with a public interface (or a VPS) must not show the setup page
    # to the internet, and Docker's port rules go around ufw and firewalld
    first=${names%%,*}; bind=${TIK_BIND:-}
    [ -n "$bind" ] || { private4 "$first" && bind=$first || bind=127.0.0.1; }
    ipv4 "$bind" || die "TIK_BIND: an IPv4 address of this host"
    port=${TIK_PORT:-8443}
    case $port in ''|*[!0-9]*) die "TIK_PORT: a number" ;; esac
    case ${TIK_IMAGE:-} in *[!A-Za-z0-9./:@_-]*) die "TIK_IMAGE: an image reference" ;; esac
    { say "# tikontrol settings, read by compose.yaml (docs/DEPLOY.md lists them all)"
      say "TIK_ROUTER=$router"
      say "TIK_TLS_NAMES=$names"
      say "TIK_PORT=$port"
      say "TIK_BIND=$bind"
      [ -n "${TIK_IMAGE:-}" ] && say "TIK_IMAGE=$TIK_IMAGE"
      :; } > .env
  fi
  $C pull || say "Couldn't download the image; using the copy already on this host."
  $C up -d
  # the first lines of the log: certificate and CA fingerprints, and the setup token on a first start
  i=0; while [ $i -lt 20 ] && ! $C logs tikontrol 2>/dev/null | grep -q 'HTTPS on'; do sleep 1; i=$((i + 1)); done
  host=$(sed -n 's/^TIK_TLS_NAMES=\([^,]*\).*/\1/p' .env); port=$(sed -n 's/^TIK_PORT=//p' .env)
  say ""
  bind=$(sed -n 's/^TIK_BIND=//p' .env)
  if [ "$bind" = 127.0.0.1 ]; then
    say "tikontrol is running, for this computer only: https://127.0.0.1:${port:-8443}"
    say "To open it from other devices, set TIK_BIND and TIK_TLS_NAMES in $DIR/.env to this host's LAN address, then: sh selfhost.sh update"
  else
    say "tikontrol is running. Open https://${host:-$bind}:${port:-8443} on this network."
  fi
  $C logs tikontrol 2>/dev/null | grep -E 'SHA-256|setup token' | sed 's/^[^|]*| //' || true
  say ""
  say "Sign in with your MikroTik admin account: tikontrol makes its own read-only user on the router and never"
  say "stores your password. Compare the router certificate SHA-256 the page shows before you connect."
  say "Trust the local CA once per device (Settings -> System) to get rid of the browser warning."
  say "Settings: $DIR/.env   Update: sh selfhost.sh update   Backup: sh selfhost.sh backup"
}

backup() {
  mkdir -p "$DIR/backups" && chmod 700 "$DIR/backups"
  f="$DIR/backups/tikontrol-$(date +%Y%m%d-%H%M%S).tar.gz"
  # the archive streams out of the helper, so this user creates the file (umask 077), not root in a container
  helper -v "$VOLUME:/data:ro" "$HELPER" tar -czf - -C /data . > "$f" || { rm -f "$f"; die "backup failed"; }
  [ -s "$f" ] && [ -z "$(find "$f" -perm -004)" ] || die "backup $f is empty or readable by others: check it"
  say "Backup: $f"
  say "It holds the key that decrypts the stored router password: keep it as private as the router's admin password."
}

restore() {
  [ -f "${1:-}" ] && [ -r "$1" ] || die "restore needs a backup file made by: sh selfhost.sh backup"
  # the archive goes in over stdin, so the helper (tikontrol's user) needs no access to the file or its folder.
  # Check it before touching anything: a readable archive of plain files and folders, no absolute or .. paths,
  # holding tikontrol's key (a wrong or broken file would otherwise leave an empty, fresh tikontrol)
  helper -i "$HELPER" sh -c '
    cat > /tmp/b.tgz
    tar -tzf /tmp/b.tgz > /tmp/list && tar -tvzf /tmp/b.tgz > /tmp/long || { echo "not a tikontrol backup (unreadable archive)"; exit 1; }
    if grep -Eq "^/|(^|/)\.\.(/|$)" /tmp/list; then echo "unsafe paths in the archive"; exit 1; fi
    if cut -c1 /tmp/long | grep -qv "^[-d]$"; then echo "the archive holds links or devices"; exit 1; fi
    grep -Eqx "(\./)?key" /tmp/list || { echo "no tikontrol key in the archive"; exit 1; }' < "$1" || die "restore refused, nothing changed"
  say "Backing up the current data first..."
  backup
  cd "$DIR"
  $C stop
  # unpack beside the data, and swap only when that worked; start tikontrol again whatever happens
  if helper -i -v "$VOLUME:/data" "$HELPER" sh -c '
    set -e; rm -rf /data/.restore; mkdir /data/.restore; tar -xzf - -C /data/.restore
    find /data -mindepth 1 -maxdepth 1 ! -name .restore -exec rm -rf {} +
    find /data/.restore -mindepth 1 -maxdepth 1 -exec mv {} /data/ \;; rmdir /data/.restore' < "$1"; then
    $C up -d; say "Restored $(basename "$1")."
  else
    $C up -d; die "restore failed while unpacking; the backup made just before is in $DIR/backups"
  fi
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
