#!/usr/bin/env bash
# Installa WPScan. Facoltativo per la Fase A: serve solo se il target usa WordPress
# (e richiede la variabile d'ambiente WPSCAN_API_TOKEN).
#   - Kali e distro con il pacchetto: apt install wpscan
#   - Ubuntu: gem install wpscan, ma serve Ruby >= 3.3 (Ubuntu 24.04 ha Ruby 3.2)
# Uso: sudo ./install_wpscan.sh   oppure   ./install_wpscan.sh (chiederà sudo)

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

# 1. Se la distro ha il pacchetto (es. Kali) e' la strada piu' semplice
if apt-cache show wpscan >/dev/null 2>&1; then
    log "Pacchetto wpscan disponibile: lo installo con apt..."
    $SUDO apt-get install -y wpscan
    ok "Installazione completata: $(wpscan --version 2>/dev/null | grep -m1 -i 'version' || echo wpscan)"
    exit 0
fi

# 2. Altrimenti via RubyGems, che richiede Ruby >= 3.3
log "Installo Ruby e gli strumenti di compilazione..."
$SUDO apt-get install -y ruby-full ruby-dev build-essential libcurl4-openssl-dev zlib1g-dev

if ! ruby -e 'exit(Gem::Version.new(RUBY_VERSION) >= Gem::Version.new("3.3") ? 0 : 1)'; then
    err "WPScan richiede Ruby >= 3.3, qui c'e' Ruby $(ruby -e 'print RUBY_VERSION')."
    err "Soluzioni: lancia la Fase A da Kali (dove basta 'sudo apt install wpscan'),"
    err "oppure installa un Ruby piu' recente con rbenv e poi 'gem install wpscan'."
    exit 1
fi

log "Installo wpscan con gem..."
$SUDO gem install wpscan

ok "Installazione completata: $(wpscan --version 2>/dev/null | grep -m1 -i 'version' || echo wpscan)"
