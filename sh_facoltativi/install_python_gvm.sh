#!/usr/bin/env bash
# Installa python-gvm (libreria per comandare OpenVAS/Greenbone) dal repository "universe".
# Facoltativo per la Fase A. NON installa Greenbone/gvmd: quello va installato a parte
# (https://greenbone.github.io/docs/).
# Uso: sudo ./install_python_gvm.sh   oppure   ./install_python_gvm.sh (chiederà sudo)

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

if grep -qi '^ID=ubuntu' /etc/os-release; then
    if grep -rqsE '^[^#].*\buniverse\b' /etc/apt/sources.list /etc/apt/sources.list.d/; then
        ok "Repository universe già attivo"
    else
        log "Attivo il repository universe..."
        $SUDO apt-get install -y software-properties-common
        $SUDO add-apt-repository -y universe
        $SUDO apt-get update
    fi
fi

log "Installo python3-gvm..."
$SUDO apt-get install -y python3-gvm

ok "Installazione completata: python-gvm $(python3 -c 'import gvm; print(gvm.get_version())' 2>/dev/null || echo installato)"
