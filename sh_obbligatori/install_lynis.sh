#!/usr/bin/env bash
# Installa Lynis (audit di hardening) dal repository Ubuntu.
# Uso: sudo ./install_lynis.sh   oppure   ./install_lynis.sh (chiederà sudo)

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# Usa sudo solo se non siamo già root
if [[ $EUID -ne 0 ]]; then
    SUDO="sudo"
else
    SUDO=""
fi

log()  { echo -e "\e[1;34m[*]\e[0m $*"; }
ok()   { echo -e "\e[1;32m[+]\e[0m $*"; }
err()  { echo -e "\e[1;31m[!]\e[0m $*" >&2; }

log "Aggiorno l'elenco dei pacchetti..."
$SUDO apt-get update

log "Installo lynis..."
$SUDO apt-get install -y lynis

ok "Installazione completata: lynis $(lynis show version 2>/dev/null || echo '?')"
