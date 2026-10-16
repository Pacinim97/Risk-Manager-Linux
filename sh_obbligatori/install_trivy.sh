#!/usr/bin/env bash
# Installa Trivy (Aqua Security) dal repository APT ufficiale.
# Uso: sudo ./install_trivy.sh   oppure   ./install_trivy.sh (chiederà sudo)

set -euo pipefail

KEYRING="/usr/share/keyrings/trivy.gpg"
LIST="/etc/apt/sources.list.d/trivy.list"
KEY_URL="https://aquasecurity.github.io/trivy-repo/deb/public.key"
REPO_LINE="deb [signed-by=${KEYRING}] https://aquasecurity.github.io/trivy-repo/deb generic main"

# Usa sudo solo se non siamo già root
if [[ $EUID -ne 0 ]]; then
    SUDO="sudo"
else
    SUDO=""
fi

log() { echo -e "\e[1;34m[*]\e[0m $*"; }
ok()  { echo -e "\e[1;32m[+]\e[0m $*"; }

# 1. Strumenti per scaricare la chiave del repository
log "Installo wget e gnupg..."
$SUDO apt-get install -y wget gnupg

# 2. Chiave GPG di Aqua Security
log "Scarico la chiave GPG di Aqua Security..."
wget -qO - "$KEY_URL" | gpg --dearmor | $SUDO tee "$KEYRING" > /dev/null
$SUDO chmod 644 "$KEYRING"

# 3. Aggiunge il repository (senza duplicare la riga se già presente)
if [[ -f "$LIST" ]] && grep -qxF "$REPO_LINE" "$LIST"; then
    ok "Repository Trivy già presente in $LIST"
else
    log "Aggiungo il repository di Trivy..."
    echo "$REPO_LINE" | $SUDO tee -a "$LIST" > /dev/null
fi

# 4. Installa
log "Aggiorno gli indici e installo Trivy..."
$SUDO apt-get update
$SUDO apt-get install -y trivy

ok "Installazione completata: $(trivy --version | head -n1)"
