#!/usr/bin/env bash
set -Eeuo pipefail

[[ ${EUID} -eq 0 ]] || { echo "Execute como root." >&2; exit 1; }

REPO="https://github.com/shadowsocks/badvpn.git"
COMMIT="d0f9183af394648e482789765e8b9d96dfa76501"
WORK="$(mktemp -d -t sshmanager-badvpn-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if ! command -v cmake >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1 || ! command -v c++ >/dev/null 2>&1; then
  apt-get update
  apt-get install -y build-essential cmake git ca-certificates
fi

git init -q "$WORK/src"
git -C "$WORK/src" remote add origin "$REPO"
git -C "$WORK/src" fetch --depth 1 origin "$COMMIT"
git -C "$WORK/src" checkout -q --detach FETCH_HEAD
[[ "$(git -C "$WORK/src" rev-parse HEAD)" == "$COMMIT" ]] || {
  echo "Commit BadVPN inesperado." >&2
  exit 2
}

cmake -S "$WORK/src" -B "$WORK/build" \
  -DBUILD_NOTHING_BY_DEFAULT=1 \
  -DBUILD_UDPGW=1 \
  -DCMAKE_BUILD_TYPE=Release
if [[ -n "${SSHMANAGER_BUILD_JOBS:-}" ]]; then
  BUILD_JOBS="$SSHMANAGER_BUILD_JOBS"
else
  BUILD_JOBS="$(nproc)"
  (( BUILD_JOBS > 2 )) && BUILD_JOBS=2
fi
[[ "$BUILD_JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "SSHMANAGER_BUILD_JOBS invalido." >&2; exit 4; }
cmake --build "$WORK/build" --parallel "$BUILD_JOBS"

[[ -x "$WORK/build/udpgw/badvpn-udpgw" ]] || {
  echo "badvpn-udpgw nao foi gerado." >&2
  exit 3
}
install -m 0755 "$WORK/build/udpgw/badvpn-udpgw" /usr/local/bin/badvpn-udpgw
/usr/local/bin/badvpn-udpgw --version

echo "BadVPN UDPGW instalado/atualizado a partir do commit ${COMMIT}."
echo "Configure pelo SSH Manager: sudo sshmanager badvpn configure"
