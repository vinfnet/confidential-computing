#!/usr/bin/env bash
set -euo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null || ! command -v caddy >/dev/null; then
    apt-get update -qq
    apt-get install -y -qq docker.io caddy curl ca-certificates openssl python3-venv tpm2-tools libtss2-dev pkg-config gcc
fi
if ! node --version 2>/dev/null | grep -q '^v22\.'; then
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
    apt-get install -y -qq nodejs
fi
if ! command -v az >/dev/null; then
    curl -fsSL https://aka.ms/InstallAzureCLIDeb | bash
fi
if ! az extension show --name confcom >/dev/null 2>&1; then
    az extension add --name confcom --version 2.1.1 --yes
fi
systemctl enable --now docker
install -d -m 755 /etc/iot /opt/iot /run/iot
if [ ! -x /opt/iot/attestation-venv/bin/python ]; then
    python3 -m venv /opt/iot/attestation-venv
    /opt/iot/attestation-venv/bin/pip install --disable-pip-version-check requests pyjwt cryptography construct
fi
if [ ! -f /opt/iot/cvm-attestation-tools/cvm-attestation/src/attestation_client.py ]; then
    curl -fsSL https://codeload.github.com/Azure/cvm-attestation-tools/tar.gz/47b0485e6663ff60be42add3c8ec3f3b0d4984ac |
        tar -xz -C /opt/iot
    mv /opt/iot/cvm-attestation-tools-47b0485e6663ff60be42add3c8ec3f3b0d4984ac /opt/iot/cvm-attestation-tools
fi
for user in iot-web iot-simulator; do
    if ! id "$user" >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
    fi
done
cd /opt/iot/source
node infra/setup-vm.mjs
npm ci --omit=dev --ignore-scripts
systemctl daemon-reload
systemctl enable --now iot-evidence iot-web iot-simulator caddy
systemctl restart iot-evidence iot-web iot-simulator caddy
