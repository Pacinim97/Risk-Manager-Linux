#!/usr/bin/env bash
# Installa Grype (Anchore) con lo script ufficiale, in /usr/local/bin.
# Facoltativo per la Fase B: seconda opinione sui pacchetti di sistema.
# Uso: sudo ./install_grype.sh   oppure   ./install_grype.sh (chiederà sudo)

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

if ! command -v curl >/dev/null; then
    log "Installo curl..."
    $SUDO apt-get update
    $SUDO apt-get install -y curl
fi

log "Scarico ed eseguo l'installer ufficiale di Grype..."
curl -sSfL https://get.anchore.io/grype | $SUDO sh -s -- -b /usr/local/bin

ok "Installazione completata: $(grype version 2>/dev/null | grep -m1 '^Version' || echo grype)"
log "Al primo avvio Grype scarica il proprio database delle vulnerabilita' (serve Internet)."
