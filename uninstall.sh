#!/usr/bin/env bash
# Remove Air Watch code and service. Config and data are kept by default.
set -euo pipefail

info() { printf '\e[1;32m[INFO]\e[0m %s\n' "$*"; }

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "Run as root: sudo bash $0" >&2; exit 1; }

systemctl disable --now airwatch.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/airwatch.service
systemctl daemon-reload >/dev/null 2>&1 || true
rm -f /usr/local/bin/airwatch
rm -rf /opt/airwatch
info "Removed Air Watch code and service."
info "Kept /etc/airwatch/config.toml and /var/lib/airwatch (alerts and baseline)."
info "Delete them manually if you no longer want the data."
