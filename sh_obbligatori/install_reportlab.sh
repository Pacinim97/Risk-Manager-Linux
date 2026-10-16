#!/usr/bin/env bash
# Installa python3-reportlab dal repository "universe" di Ubuntu.
# Uso: sudo ./install_reportlab.sh   oppure   ./install_reportlab.sh (chiederà sudo)

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# Usa sudo solo se non siamo già root
if [[ $EUID -ne 0 ]]; then
    SUDO="sudo"
else
    SUDO=""
fi

log() { echo -e "\e[1;34m[*]\e[0m $*"; }
ok()  { echo -e "\e[1;32m[+]\e[0m $*"; }

# 1. Aggiorna l'elenco dei pacchetti
log "Aggiorno l'elenco dei pacchetti..."
$SUDO apt-get update

# 2. Attiva il repository "universe" (solo su Ubuntu e solo se manca)
if grep -qi '^ID=ubuntu' /etc/os-release; then
    if grep -rqsE '^[^#].*\buniverse\b' /etc/apt/sources.list /etc/apt/sources.list.d/; then
        ok "Repository universe già attivo"
    else
        log "Attivo il repository universe..."
        $SUDO apt-get install -y software-properties-common
        $SUDO add-apt-repository -y universe
        $SUDO apt-get update
    fi
else
    log "Sistema non Ubuntu: salto l'attivazione di universe"
fi

# 3. Installa reportlab per il Python di sistema
log "Installo python3-reportlab..."
$SUDO apt-get install -y python3-reportlab

ok "Installazione completata: reportlab $(python3 -c 'import reportlab; print(reportlab.Version)')"
