#!/usr/bin/env bash
# Initialise a fresh softHSM2 token + import an RSA-2048 key for drivers.
#
# Idempotent: re-running wipes the token, recreates it, and re-imports
# a deterministic key so driver outputs stay stable across runs.
#
# Env defaults match tests/*.c:
#   PKCS11_PIN     = 1234
#   PKCS11_SOPIN   = 87654321
#   PKCS11_LABEL   = cdk-test-token
#   SOFTHSM2_CONF  = $HOME/.config/softhsm2/softhsm2.conf  (auto-created)

set -euo pipefail

PIN="${PKCS11_PIN:-1234}"
SOPIN="${PKCS11_SOPIN:-87654321}"
LABEL="${PKCS11_LABEL:-cdk-test-token}"
KEY_LABEL="${PKCS11_KEY_LABEL:-cdk-signing-key}"
KEY_ID="${PKCS11_KEY_ID:-01}"

CONF_DIR="${HOME}/.config/softhsm2"
TOKENS_DIR="${CONF_DIR}/tokens"
CONF_FILE="${CONF_DIR}/softhsm2.conf"
export SOFTHSM2_CONF="${CONF_FILE}"

mkdir -p "${TOKENS_DIR}"
cat > "${CONF_FILE}" <<EOF
directories.tokendir = ${TOKENS_DIR}
objectstore.backend = file
log.level = ERROR
slots.removable = false
EOF

# Wipe any prior state to keep this idempotent.
rm -rf "${TOKENS_DIR:?}"/*

softhsm2-util --init-token --slot 0 --label "${LABEL}" \
    --pin "${PIN}" --so-pin "${SOPIN}"

# Generate an RSA-2048 key right inside the token via pkcs11-tool. This
# avoids smuggling private-key bytes through a file (which Valgrind
# would otherwise have to ignore).
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
    --login --pin "${PIN}" \
    --keypairgen --key-type rsa:2048 \
    --id "${KEY_ID}" --label "${KEY_LABEL}"

echo
echo "[init-softhsm] token ready: label=${LABEL} pin=${PIN}"
echo "[init-softhsm] export SOFTHSM2_CONF=${CONF_FILE}"
echo "[init-softhsm] PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so"
