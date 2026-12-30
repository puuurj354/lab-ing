#!/usr/bin/env bash
set -euo pipefail

APP_NAME="lab-ing"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_SRC="${SCRIPT_DIR}/target/release/${APP_NAME}"
ICON_SRC="${SCRIPT_DIR}/assets/${APP_NAME}.svg"

BIN_DIR="${HOME}/.local/bin"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
DESKTOP_DIR="${HOME}/.local/share/applications"

BIN_DST="${BIN_DIR}/${APP_NAME}"
ICON_DST="${ICON_DIR}/${APP_NAME}.svg"
DESKTOP_DST="${DESKTOP_DIR}/${APP_NAME}.desktop"

if [[ "${1:-}" == "--uninstall" ]]; then
    rm -f "${BIN_DST}" "${ICON_DST}" "${DESKTOP_DST}"
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "${DESKTOP_DIR}" >/dev/null 2>&1 || true
    fi
    echo "Uninstalled ${APP_NAME} (your labs & images in ~/.local/share/lab-ing were preserved)."
    exit 0
fi

if [[ ! -f "${BIN_SRC}" ]]; then
    echo "Release binary not found at ${BIN_SRC}. Building with 'cargo build --release'..."
    (cd "${SCRIPT_DIR}" && cargo build --release)
fi

if [[ ! -f "${BIN_SRC}" ]]; then
    echo "Error: build did not produce ${BIN_SRC}." >&2
    exit 1
fi

mkdir -p "${BIN_DIR}" "${ICON_DIR}" "${DESKTOP_DIR}"
install -m 755 "${BIN_SRC}" "${BIN_DST}"

if [[ -f "${ICON_SRC}" ]]; then
    install -m 644 "${ICON_SRC}" "${ICON_DST}"
fi

cat > "${DESKTOP_DST}" <<EOF
[Desktop Entry]
Type=Application
Name=Lab-ing
GenericName=Interactive Network Laboratory
Comment=Network topology simulator, Real QEMU/Docker lab, Proxmox VE & FTTH GPON analyzer
Exec=${BIN_DST}
Icon=${APP_NAME}
Terminal=false
Categories=Network;Development;Education;Utility;
Keywords=network;router;qemu;docker;gns3;silab;ftth;gpon;proxmox;wireshark;
StartupWMClass=lab-ing
EOF

chmod 644 "${DESKTOP_DST}"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${DESKTOP_DIR}" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "Installed ${APP_NAME}:"
echo "  Binary:   ${BIN_DST}"
echo "  Icon:     ${ICON_DST}"
echo "  Launcher: ${DESKTOP_DST}"
echo ""
echo "Launch from your Application Menu ('Lab-ing') or run: ${APP_NAME}"
