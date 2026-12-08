#!/usr/bin/env bash
#
# WAZUH build, step 2: install Wazuh (indexer, server, dashboard) on one host.
#
# Uses Wazuh's official installation assistant in all-in-one mode, pinned to
# the 4.14 release line. The assistant generates the TLS certificates and the
# passwords; it prints the dashboard "admin" password at the end and stores
# all generated passwords in /root/wazuh-install/wazuh-install-files.tar.
# Nothing secret is written to this repository.
#
# Usage (on the WAZUH VM, after 01-configure-host.sh):
#   sudo bash /media/sf_repo/lab/wazuh/02-install-wazuh.sh

set -euo pipefail

WAZUH_MAJOR="4.14"
EXPECTED_IP="10.10.10.50"
WORK_DIR="/root/wazuh-install"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run this script with sudo." >&2
    exit 1
fi

if ! ip -4 addr show | grep -q "inet ${EXPECTED_IP}/"; then
    echo "Static IP ${EXPECTED_IP} not found. Run 01-configure-host.sh first." >&2
    exit 1
fi

if systemctl list-unit-files wazuh-manager.service >/dev/null 2>&1 \
   && systemctl is-active --quiet wazuh-manager; then
    echo "Wazuh is already installed and running. Nothing to do."
    exit 0
fi

echo "=== Updating the operating system (several minutes) ==="
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a          # restart services without prompting
apt-get update
apt-get -y upgrade
apt-get -y install curl

echo "=== Downloading the Wazuh ${WAZUH_MAJOR} installation assistant ==="
mkdir -p "${WORK_DIR}"
chmod 700 "${WORK_DIR}"
cd "${WORK_DIR}"
curl -sSfLO "https://packages.wazuh.com/${WAZUH_MAJOR}/wazuh-install.sh"

echo "=== Installing Wazuh all-in-one (15-30 minutes) ==="
bash wazuh-install.sh -a

echo
echo "=== Service status ==="
for svc in wazuh-indexer wazuh-manager wazuh-dashboard filebeat; do
    printf '%-16s %s\n' "${svc}" "$(systemctl is-active "${svc}" || true)"
done

echo
echo "Save the 'admin' password printed above in your password manager."
echo "All generated passwords: ${WORK_DIR}/wazuh-install-files.tar (root only)."
echo "Dashboard from the host PC: https://localhost:8443"
