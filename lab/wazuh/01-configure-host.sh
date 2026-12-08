#!/usr/bin/env bash
#
# WAZUH build, step 1: static IP address, DNS, time zone and hostname.
#
# The SIEM needs a fixed address because every Wazuh agent is configured to
# send its events to it. This script:
#   1. Disables cloud-init network management (it would restore DHCP).
#   2. Writes a netplan file with a static address on the lab network.
#   3. Sets the time zone to UTC to match the Windows hosts.
#   4. Applies the configuration and checks connectivity.
#
# Usage (on the WAZUH VM):
#   sudo bash /media/sf_repo/lab/wazuh/01-configure-host.sh

set -euo pipefail

# Lab addressing plan (see README.md)
IP_ADDRESS="10.10.10.50"
PREFIX_LENGTH="24"
GATEWAY="10.10.10.1"
DNS_SERVERS="10.10.10.10, 10.10.10.1"   # DC01 first, NAT gateway as fallback
HOST_NAME="wazuh"
NETPLAN_FILE="/etc/netplan/60-lab-static.yaml"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run this script with sudo." >&2
    exit 1
fi

# First non-loopback interface (enp0s3 on VirtualBox)
IFACE="$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}')"
if [[ -z "${IFACE}" ]]; then
    echo "No network interface found." >&2
    exit 1
fi
echo "Configuring interface ${IFACE}"

# Stop cloud-init from regenerating a DHCP configuration on boot
echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg

# Keep the installer's DHCP file for reference, but stop netplan from loading it
for f in /etc/netplan/*.yaml; do
    [[ "${f}" == "${NETPLAN_FILE}" ]] && continue
    [[ -e "${f}" ]] && mv "${f}" "${f}.disabled"
done

cat > "${NETPLAN_FILE}" <<EOF
network:
  version: 2
  ethernets:
    ${IFACE}:
      dhcp4: false
      addresses: [${IP_ADDRESS}/${PREFIX_LENGTH}]
      routes:
        - to: default
          via: ${GATEWAY}
      nameservers:
        addresses: [${DNS_SERVERS}]
        search: [lab.local]
EOF
chmod 600 "${NETPLAN_FILE}"

timedatectl set-timezone UTC
hostnamectl set-hostname "${HOST_NAME}"

netplan apply
sleep 3

echo
echo "--- Connectivity checks ---"
check() {
    local name="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo "[PASS] ${name}"
    else
        echo "[FAIL] ${name}"
    fi
}
check "Static address assigned"   ip -4 addr show dev "${IFACE}" to "${IP_ADDRESS}/${PREFIX_LENGTH}"
check "Gateway reachable"         ping -c 2 -W 2 "${GATEWAY}"
check "Internet name resolution"  getent hosts packages.wazuh.com
check "DC01 reachable"            ping -c 2 -W 2 10.10.10.10

echo
ip -4 -brief addr show dev "${IFACE}"
echo "Time zone: $(timedatectl show -p Timezone --value)"
echo "Note: 'DC01 reachable' fails if DC01 is powered off. That is expected."
