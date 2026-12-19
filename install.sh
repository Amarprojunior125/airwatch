#!/usr/bin/env bash
# Install Air Watch on Raspberry Pi OS.
# Usage: sudo bash install.sh [--enable] [--skip-apt]
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="/opt/airwatch"
CONFIG_DIR="/etc/airwatch"
CONFIG_FILE="$CONFIG_DIR/config.toml"
DATA_DIR="/var/lib/airwatch"
UNIT="/etc/systemd/system/airwatch.service"
ENABLE=0
SKIP_APT=0
WITH_LLM=0

step() { printf '\e[1;34m[STEP]\e[0m %s\n' "$*"; }
info() { printf '\e[1;32m[INFO]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[WARN]\e[0m %s\n' "$*"; }
fail() { printf '\e[1;31m[FAIL]\e[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: sudo bash install.sh [options]

Options:
  --enable     Enable and start airwatch.service after install.
  --skip-apt   Do not run apt-get.
  --with-llm   Install llama-cpp-python and download the tiny local LLM
               (about 105 MB) to /var/lib/airwatch/models.
  -h, --help   Show this help.

Without --enable the service is installed but not started. Start it with:
  sudo systemctl enable --now airwatch.service
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --enable) ENABLE=1; shift ;;
    --skip-apt) SKIP_APT=1; shift ;;
    --with-llm) WITH_LLM=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "Unknown option: $1" ;;
  esac
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || fail "Run this installer as root: sudo bash $0"
[[ -f "$SRC_DIR/airwatch/__init__.py" ]] || fail "Run this script from the Air Watch repo root."
[[ -f "$SRC_DIR/bin/airwatch" ]] || fail "Run this script from the Air Watch repo root."
[[ -f "$SRC_DIR/systemd/airwatch.service" ]] || fail "Run this script from the Air Watch repo root."

if [[ $SKIP_APT -eq 0 ]]; then
  step "Installing system packages ..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq || warn "apt-get update reported errors; continuing with cached lists."
  for pkg in iw bluez rfkill iproute2 fonts-dejavu-core; do
    apt-get install -y --no-install-recommends "$pkg" || warn "Could not install $pkg; continuing."
  done
  for pkg in python3-bleak python3-pil python3-numpy python3-spidev python3-rpi.gpio; do
    apt-get install -y --no-install-recommends "$pkg" || warn "Could not install $pkg; continuing."
  done
  if ! python3 -c "import bleak" >/dev/null 2>&1; then
    step "Installing bleak with pip ..."
    python3 -m pip install --break-system-packages --quiet bleak \
      || python3 -m pip install --quiet bleak \
      || warn "bleak is not importable. BLE detection will be disabled until it is installed."
  fi
else
  info "Skipping apt (--skip-apt)."
fi

step "Copying Air Watch to $PREFIX ..."
install -d -m 0755 "$PREFIX" "$CONFIG_DIR"
install -d -m 0750 "$DATA_DIR"
tar -C "$SRC_DIR" \
  --exclude='__pycache__' --exclude='*.pyc' --exclude='.git' \
  --exclude='tests' --exclude='preview.png' --exclude='airwatch-data' \
  -cf - airwatch bin config.example.toml requirements.txt README.md LICENSE docs systemd \
  | tar -C "$PREFIX" -xf -
chmod +x "$PREFIX/bin/airwatch"
ln -sfn "$PREFIX/bin/airwatch" /usr/local/bin/airwatch

if [[ -f "$CONFIG_FILE" ]]; then
  info "Keeping existing $CONFIG_FILE"
else
  install -m 0640 "$SRC_DIR/config.example.toml" "$CONFIG_FILE"
  info "Created $CONFIG_FILE"
fi

if [[ $WITH_LLM -eq 1 ]]; then
  step "Installing tiny local LLM backend ..."
  if ! python3 -c "import llama_cpp" >/dev/null 2>&1; then
    python3 -m pip install --break-system-packages --quiet llama-cpp-python \
      || python3 -m pip install --quiet llama-cpp-python \
      || warn "llama-cpp-python is not installed. The AI controller will use the rule fallback."
  fi
  bash "$SRC_DIR/bin/get-model.sh" "$DATA_DIR/models" \
    || warn "Could not download the LLM model. The AI controller will use the rule fallback."
  chown -R root:root "$DATA_DIR/models" 2>/dev/null || true
else
  info "LLM backend is optional: re-run with --with-llm to install llama-cpp-python and the model."
fi

step "Installing systemd unit ..."
install -m 0644 "$PREFIX/systemd/airwatch.service" "$UNIT"
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
else
  warn "systemd is not running; skipped daemon-reload."
fi

info "Installed Air Watch in $PREFIX"
info "Config: $CONFIG_FILE"
info "Data:   $DATA_DIR"
info "Check hardware with: airwatch diagnose --config $CONFIG_FILE"
if [[ $ENABLE -eq 1 ]]; then
  step "Enabling and starting airwatch.service ..."
  systemctl enable airwatch.service
  systemctl restart airwatch.service
  systemctl --no-pager --full status airwatch.service | head -30 || true
  info "Dashboard: http://<pi-ip>:8077/"
else
  info "Service installed but not started."
  info "Start it with: sudo systemctl enable --now airwatch.service"
  info "The service owns the LCD HAT while running. KEY3 on the LCD exits to the launcher."
fi
info "Air Watch switches wlan1 to monitor mode while running and restores it on stop."
