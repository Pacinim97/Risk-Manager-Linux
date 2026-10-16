#!/usr/bin/env bash
# Installa Nmap dal repository Ubuntu (include lo script NSE "vulners").
# Uso: sudo ./install_nmap.sh   oppure   ./install_nmap.sh (chiederà sudo)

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

log "Installo nmap..."
$SUDO apt-get install -y nmap

ok "Installazione completata: $(nmap --version | head -n1)"
