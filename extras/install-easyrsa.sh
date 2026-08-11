#!/usr/bin/env bash
set -Eeuo pipefail

[[ ${EUID} -eq 0 ]] || { echo "Execute como root." >&2; exit 1; }

VERSION="3.2.6"
ARCHIVE="EasyRSA-${VERSION}.tgz"
URL="https://github.com/OpenVPN/easy-rsa/releases/download/v${VERSION}/${ARCHIVE}"
SHA256="c2572990ce91112eef8d1b8e4a3b58790da95b68501785c621f69121dfbd22d7"
TARGET="/usr/local/lib/sshmanager/easy-rsa"
PATCH_COMMIT="9d34430bd2b5fea60c8b3d9a8577cc1d507a138e"
WORK="$(mktemp -d -t sshmanager-easyrsa-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
  apt-get update
  apt-get install -y ca-certificates curl tar openssl
fi

curl --fail --location --proto '=https' --tlsv1.2 --retry 3 --output "$WORK/$ARCHIVE" "$URL"
printf '%s  %s\n' "$SHA256" "$WORK/$ARCHIVE" | sha256sum --check --status || {
  echo "Checksum do Easy-RSA nao confere." >&2
  exit 2
}

tar -xzf "$WORK/$ARCHIVE" -C "$WORK"
EASYRSA_BIN="$(find "$WORK" -mindepth 2 -maxdepth 3 -type f -name easyrsa -print -quit)"
[[ -n "$EASYRSA_BIN" && -x "$EASYRSA_BIN" ]] || { echo "Arquivo easyrsa nao encontrado no pacote oficial." >&2; exit 3; }
SOURCE="$(dirname "$EASYRSA_BIN")"

STAGE="${TARGET}.new.$$"
rm -rf "$STAGE"
install -d -m 0755 "$(dirname "$TARGET")" "$STAGE"
cp -a "$SOURCE"/. "$STAGE"/

# Easy-RSA 3.2.6 possui um bug confirmado upstream em verify_working_env():
# ele limpa require_pki/require_ca antes de comandos como gen-crl.
# O fix oficial e o commit 9d34430 (uma unica linha removida) e entrara no 3.2.7.
PATCH_MATCHES="$(grep -cF 'require_pki require_ca' "$STAGE/easyrsa" || true)"
[[ "$PATCH_MATCHES" == "1" ]] || {
  echo "Nao foi possivel aplicar com seguranca o patch upstream ${PATCH_COMMIT}: assinatura esperada nao encontrada exatamente uma vez." >&2
  exit 4
}
sed -i '/require_pki require_ca/d' "$STAGE/easyrsa"
if grep -Fq 'require_pki require_ca' "$STAGE/easyrsa"; then
  echo "Patch upstream ${PATCH_COMMIT} nao foi aplicado." >&2
  exit 4
fi
printf '%s\n' "$PATCH_COMMIT" > "$STAGE/SSHMANAGER_UPSTREAM_PATCH"

chown -R root:root "$STAGE"
chmod 0755 "$STAGE/easyrsa"
chmod 0644 "$STAGE/SSHMANAGER_UPSTREAM_PATCH"

OLD="${TARGET}.old"
rm -rf "$OLD"
if [[ -d "$TARGET" ]]; then
  mv "$TARGET" "$OLD"
fi
if ! mv "$STAGE" "$TARGET"; then
  [[ -d "$OLD" ]] && mv "$OLD" "$TARGET"
  echo "Falha ao ativar Easy-RSA novo." >&2
  exit 4
fi
if ! "$TARGET/easyrsa" --version; then
  rm -rf "$TARGET"
  [[ -d "$OLD" ]] && mv "$OLD" "$TARGET"
  echo "Easy-RSA novo falhou no smoke test; rollback executado." >&2
  exit 5
fi
rm -rf "$OLD"

echo "Easy-RSA ${VERSION} + patch upstream ${PATCH_COMMIT} instalado e verificado em ${TARGET}."
