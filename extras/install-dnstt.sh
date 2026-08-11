#!/usr/bin/env bash
set -Eeuo pipefail

DNSTT_VERSION="v1.20260501.0"
DNSTT_REPO="https://www.bamsoftware.com/git/dnstt.git"
DNSTT_USER="sshmanager-dnstt"
DNSTT_GROUP="sshmanager-dnstt"
DNSTT_DIR="/etc/sshmanager/dnstt"

[[ ${EUID} -eq 0 ]] || { echo "Execute como root." >&2; exit 1; }

WORK="$(mktemp -d -t sshmanager-dnstt-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if ! command -v go >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
  apt-get update
  apt-get install -y golang-go git ca-certificates
fi

git clone --depth 1 --branch "$DNSTT_VERSION" "$DNSTT_REPO" "$WORK/src"
(cd "$WORK/src/dnstt-server" && go build -trimpath -ldflags='-s -w' -o "$WORK/dnstt-server")
install -m 0755 "$WORK/dnstt-server" /usr/local/bin/dnstt-server

if ! getent group "$DNSTT_GROUP" >/dev/null 2>&1; then
  groupadd --system "$DNSTT_GROUP"
fi
if ! id -u "$DNSTT_USER" >/dev/null 2>&1; then
  useradd --system --gid "$DNSTT_GROUP" --home-dir /nonexistent --shell /usr/sbin/nologin "$DNSTT_USER"
fi

install -d -o root -g "$DNSTT_GROUP" -m 0750 "$DNSTT_DIR"
if [[ ! -s "$DNSTT_DIR/server.key" || ! -s "$DNSTT_DIR/server.pub" ]]; then
  rm -f "$DNSTT_DIR/server.key" "$DNSTT_DIR/server.pub"
  /usr/local/bin/dnstt-server -gen-key \
    -privkey-file "$DNSTT_DIR/server.key" \
    -pubkey-file "$DNSTT_DIR/server.pub"
fi
chown root:"$DNSTT_GROUP" "$DNSTT_DIR/server.key" "$DNSTT_DIR/server.pub"
chmod 0640 "$DNSTT_DIR/server.key"
chmod 0644 "$DNSTT_DIR/server.pub"

printf 'dnstt-server %s instalado em /usr/local/bin/dnstt-server\n' "$DNSTT_VERSION"
printf 'Chave publica: %s/server.pub\n' "$DNSTT_DIR"
printf 'Agora execute: sudo sshmanager -> SlowDNS / dnstt -> Configurar.\n'
