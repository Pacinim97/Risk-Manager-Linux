#!/usr/bin/env bash
# Installa lo script NSE "vulners" di Nmap, se manca (di solito e' gia' incluso in nmap).
# Facoltativo per la Fase A: senza, Nmap trova porte e versioni ma nessuna CVE.
# Uso: sudo ./install_nmap_vulners.sh   oppure   ./install_nmap_vulners.sh (chiederà sudo)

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

URL="https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse"
DIR="/usr/share/nmap/scripts"

if ! command -v nmap >/dev/null; then
    err "nmap non e' installato: esegui prima sh_obbligatori/install_nmap.sh"
    exit 1
fi

if [[ -f "$DIR/vulners.nse" ]]; then
    ok "Script vulners gia' presente in $DIR"
else
    if ! command -v curl >/dev/null; then
        $SUDO apt-get update
        $SUDO apt-get install -y curl
    fi
    log "Scarico vulners.nse..."
    TMP="$(mktemp)"
    curl -fsSL "$URL" -o "$TMP"
    $SUDO install -m 644 "$TMP" "$DIR/vulners.nse"
    rm -f "$TMP"
fi

log "Aggiorno il database degli script di Nmap..."
$SUDO nmap --script-updatedb >/dev/null

ok "Script vulners pronto"
