#!/usr/bin/env bash
set -Eeuo pipefail

REPO_URL="https://github.com/twossh/sshmanager-cpp.git"
INSTALL_PATH="/usr/local/bin/sshmanager"
TMP=""

log(){ printf '\033[1;36m[sshmanager]\033[0m %s\n' "$*"; }
die(){ printf '\033[1;31m[erro]\033[0m %s\n' "$*" >&2; exit 1; }
cleanup(){ [[ -n "$TMP" && -d "$TMP" ]] && rm -rf "$TMP"; }
trap cleanup EXIT
trap 'die "Falha na linha ${LINENO}."' ERR

[[ "$(uname -s)" == "Linux" ]] || die "Requer Linux."
[[ -r /etc/os-release ]] || die "Nao foi possivel detectar o sistema."
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || die "Use Ubuntu 24.04 ou superior."
dpkg --compare-versions "${VERSION_ID}" ge "24.04" || die "Ubuntu ${VERSION_ID} nao suportado."

if [[ ${EUID} -eq 0 ]]; then
  SUDO=""
else
  command -v sudo >/dev/null || die "Execute como root ou use sudo."
  SUDO="sudo"
fi

log "Atualizando indice de pacotes..."
${SUDO} apt-get update
log "Instalando dependencias base..."
${SUDO} apt-get install -y \
  build-essential cmake g++ git ca-certificates curl tar \
  openssh-server openssl openvpn stunnel4

SOURCE=""
SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
if [[ -n "$SCRIPT_SOURCE" && -f "$SCRIPT_SOURCE" ]]; then
  DIR="$(cd -- "$(dirname -- "$SCRIPT_SOURCE")" && pwd)"
  [[ -f "$DIR/CMakeLists.txt" && -d "$DIR/src" ]] && SOURCE="$DIR"
fi
if [[ -z "$SOURCE" ]]; then
  TMP="$(mktemp -d -t sshmanager-build-XXXXXX)"
  SOURCE="$TMP/source"
  log "Clonando $REPO_URL..."
  git clone --depth 1 --branch main "$REPO_URL" "$SOURCE"
fi

BUILD="${TMP:-$SOURCE}/build"
[[ "$BUILD" == "$SOURCE/build" ]] && rm -rf "$BUILD"
cmake -S "$SOURCE" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
if [[ -n "${SSHMANAGER_BUILD_JOBS:-}" ]]; then
  BUILD_JOBS="$SSHMANAGER_BUILD_JOBS"
else
  BUILD_JOBS="$(nproc)"
  (( BUILD_JOBS > 2 )) && BUILD_JOBS=2
fi
[[ "$BUILD_JOBS" =~ ^[1-9][0-9]*$ ]] || die "SSHMANAGER_BUILD_JOBS invalido."
cmake --build "$BUILD" --parallel "$BUILD_JOBS"
[[ -x "$BUILD/sshmanager" ]] || die "Binario nao encontrado."

${SUDO} install -m 0755 "$BUILD/sshmanager" "$INSTALL_PATH"
${SUDO} install -d -m 0755 /usr/local/lib/sshmanager
${SUDO} install -m 0755 "$SOURCE/extras/install-badvpn.sh" /usr/local/lib/sshmanager/install-badvpn.sh
${SUDO} install -m 0755 "$SOURCE/extras/install-dnstt.sh" /usr/local/lib/sshmanager/install-dnstt.sh
${SUDO} install -m 0755 "$SOURCE/extras/install-easyrsa.sh" /usr/local/lib/sshmanager/install-easyrsa.sh

log "Instalando Easy-RSA oficial e verificado para o modulo OpenVPN..."
${SUDO} bash /usr/local/lib/sshmanager/install-easyrsa.sh

"$INSTALL_PATH" --version
printf '\nInstalacao concluida. Execute: sudo sshmanager\n'
