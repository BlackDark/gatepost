#!/bin/bash

# Throwaway TLS material for the mock-oidc-tls suite: a CA (fed to the plugin as
# cABundle), a leaf signed by it, and an unrelated CA for the negative test.

set -euo pipefail

# The script is invoked as ./gencerts.sh from whatever directory bun happens to
# be in, and every path below is relative, so anchor on the script's own
# directory instead of $PWD.
cd "$(dirname "$0")"

CERT_DIR="./certificates"

rm -rf "${CERT_DIR}"
mkdir -p "${CERT_DIR}"

# --- Test CA -------------------------------------------------------------
# Self-signed, CA:TRUE. ca.pem is what the positive tests hand to the plugin.
CA_KEY="${CERT_DIR}/ca.key"
CA_CERT="${CERT_DIR}/ca.pem"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${CA_KEY}" 2>/dev/null
openssl req -x509 -new -nodes -key "${CA_KEY}" -sha256 -days 3650 \
    -out "${CA_CERT}" \
    -subj "/O=Mock OIDC Test/CN=Mock OIDC Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "CA created:            ${CA_CERT}"

# --- Leaf certificate for CN=localhost -----------------------------------
# SANs cover both spellings the tests use: the plugin inside the traefik
# container reaches the mock through the extra_hosts alias `localhost`, and the
# liveness guard connects to 127.0.0.1:8443 directly.
LEAF_KEY="${CERT_DIR}/website.key"
LEAF_CSR="${CERT_DIR}/website.csr"
LEAF_CERT="${CERT_DIR}/website.pem"
LEAF_EXT="${CERT_DIR}/website.ext"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${LEAF_KEY}" 2>/dev/null
openssl req -new -key "${LEAF_KEY}" -out "${LEAF_CSR}" \
    -subj "/O=Mock OIDC Test/CN=localhost"

cat >"${LEAF_EXT}" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl x509 -req -in "${LEAF_CSR}" -CA "${CA_CERT}" -CAkey "${CA_KEY}" -CAcreateserial \
    -out "${LEAF_CERT}" -days 3650 -sha256 -extfile "${LEAF_EXT}"

echo "Leaf certificate:      ${LEAF_CERT}"

# Keystore and key passwords are empty to match config.json.
openssl pkcs12 -export -out "${CERT_DIR}/mock_oidc.p12" \
    -inkey "${LEAF_KEY}" -in "${LEAF_CERT}" -certfile "${CA_CERT}" \
    -passout pass:
# nginx needs the leaf plus the issuing CA.
cat "${LEAF_CERT}" "${CERT_DIR}/ca.pem" > "${CERT_DIR}/fullchain.pem"

echo "PKCS12 keystore:       ${CERT_DIR}/mock_oidc.p12"

# T4 hands this CA to the plugin: valid, but it did not sign the leaf.
OTHER_CA_KEY="${CERT_DIR}/other_ca.key"
OTHER_CA_CERT="${CERT_DIR}/other_ca.pem"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${OTHER_CA_KEY}" 2>/dev/null
openssl req -x509 -new -nodes -key "${OTHER_CA_KEY}" -sha256 -days 3650 \
    -out "${OTHER_CA_CERT}" \
    -subj "/O=Mock OIDC Test/CN=Unrelated Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "Unrelated CA:          ${OTHER_CA_CERT}"

rm -f "${LEAF_CSR}" "${LEAF_EXT}"

# The mock-oauth2-server image runs as a non-root user, and both /certificates
# mounts are read-only, so every file has to be world-readable and the
# directory traversable.
chmod 755 "${CERT_DIR}"
find "${CERT_DIR}" -type f -exec chmod 644 {} +

cat <<EOF

Certificates created successfully:
- CA (use as cABundleFile): ${CA_CERT}
- Leaf (CN=localhost):       ${LEAF_CERT}
- PKCS12 keystore:           ${CERT_DIR}/mock_oidc.p12 (store and key password are both empty)
- Unrelated CA (T4):         ${OTHER_CA_CERT}
EOF