#!/usr/bin/env bash
#
# Copy the repository's Wazuh rules to the manager, validate them and restart.
#
# Usage (on the WAZUH VM):
#   sudo bash /media/sf_repo/lab/wazuh/03-deploy-rules.sh

set -euo pipefail

SRC="$(cd "$(dirname "$0")/../../detections/wazuh" && pwd)"
DEST="/var/ossec/etc/rules"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run this script with sudo." >&2
    exit 1
fi

for file in "${SRC}"/*.xml; do
    install -o wazuh -g wazuh -m 660 "${file}" "${DEST}/$(basename "${file}")"
    echo "Copied $(basename "${file}")"
done

echo "=== Validating rules ==="
if ! /var/ossec/bin/wazuh-analysisd -t; then
    echo "[FAIL] Rule validation failed. Manager was NOT restarted." >&2
    exit 1
fi

systemctl restart wazuh-manager
if systemctl is-active --quiet wazuh-manager; then
    echo "[PASS] Rules deployed, wazuh-manager is running."
else
    echo "[FAIL] wazuh-manager did not start." >&2
    exit 1
fi
