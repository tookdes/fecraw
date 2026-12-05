#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_BIN="/usr/local/bin"
INSTALL_LIB="/usr/local/lib/fecraw"
CONFIG_DIR="/etc/fecraw"
SERVICE_FILE="/etc/systemd/system/fecraw.service"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info() { echo -e "${GREEN}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || error "This script must be run as root"

# The same installer is shipped in two layouts:
#   source tree: scripts/install.sh + ../makefile + ../build/
#   binary tar:  install.sh + fecraw + libudp2raw_raw.so in the same directory
if [ -f "$SCRIPT_DIR/../makefile" ] && [ -d "$SCRIPT_DIR/../scripts" ]; then
    PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
    MODE="source"
    TUI_SRC="$PROJECT_DIR/scripts/fecraw-tui"
    SERVICE_SRC="$PROJECT_DIR/systemd/fecraw.service"

    info "Checking build dependencies..."
    command -v g++ >/dev/null 2>&1 || error "g++ not found. Install with: apt install build-essential"
    [ -f /usr/include/openssl/evp.h ] || error "OpenSSL development headers not found. Install with: apt install libssl-dev"

    info "Building fecraw..."
    cd "$PROJECT_DIR"
    make clean
    make -j"$(nproc)"
    FEC_RAW="$PROJECT_DIR/fecraw"
    RAW_SO="$PROJECT_DIR/build/libudp2raw_raw.so"
else
    PROJECT_DIR="$SCRIPT_DIR"
    MODE="prebuilt"
    FEC_RAW="$PROJECT_DIR/fecraw"
    RAW_SO="$PROJECT_DIR/libudp2raw_raw.so"
    TUI_SRC="$PROJECT_DIR/fecraw-tui"
    SERVICE_SRC="$PROJECT_DIR/fecraw.service"

    [ -x "$FEC_RAW" ] || error "Prebuilt fecraw binary not found beside install.sh"
    [ -f "$RAW_SO" ] || error "Prebuilt libudp2raw_raw.so not found beside install.sh"
fi

info "Installing fecraw ($MODE)..."
install -m 755 "$FEC_RAW" "$INSTALL_BIN/fecraw"
install -d "$INSTALL_LIB"
install -m 755 "$RAW_SO" "$INSTALL_LIB/libudp2raw_raw.so"
[ -f "$TUI_SRC" ] && install -m 755 "$TUI_SRC" "$INSTALL_BIN/fecraw-tui"
ldconfig 2>/dev/null || true

if [ -f "$SERVICE_SRC" ]; then
    info "Installing systemd service..."
    install -m 644 "$SERVICE_SRC" "$SERVICE_FILE"
    systemctl daemon-reload
fi

info "Setting up configuration..."
mkdir -p "$CONFIG_DIR"

if [ ! -f "$CONFIG_DIR/fecraw.toml" ]; then
    echo ""
    echo "No configuration found. Choose mode:"
    echo "  1) Server"
    echo "  2) Client"
    echo "  3) Skip (configure later)"
    read -r -p "Choice [1/2/3]: " choice

    case "$choice" in
        1)
            "$INSTALL_BIN/fecraw" --gen-config-server "$CONFIG_DIR/fecraw.toml"
            chmod 600 "$CONFIG_DIR/fecraw.toml"
            info "Server config generated at $CONFIG_DIR/fecraw.toml"
            warn "Edit the key before starting the service."
            ;;
        2)
            "$INSTALL_BIN/fecraw" --gen-config-client "$CONFIG_DIR/fecraw.toml"
            chmod 600 "$CONFIG_DIR/fecraw.toml"
            info "Client config generated at $CONFIG_DIR/fecraw.toml"
            warn "Edit the server address and key before starting the service."
            ;;
        *)
            info "Skipping config generation."
            ;;
    esac
else
    info "Configuration already exists: $CONFIG_DIR/fecraw.toml"
fi

info "fecraw installation complete"
info "Start:  systemctl start fecraw"
info "Logs:   journalctl -u fecraw -f"
