#!/usr/bin/env bash
# Installa OSV-Scanner (Google) dall'ultima release ufficiale su GitHub, in /usr/local/bin.
# Facoltativo per la Fase B: dipendenze applicative (pip, npm, ...).
# Uso: sudo ./install_osv_scanner.sh   oppure   ./install_osv_scanner.sh (chiederà sudo)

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

API="https://api.github.com/repos/google/osv-scanner/releases/latest"
DEST="/usr/local/bin/osv-scanner"

case "$(uname -m)" in
    x86_64)        ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) err "Architettura non supportata: $(uname -m)"; exit 1 ;;
esac

if ! command -v curl >/dev/null; then
    log "Installo curl..."
    $SUDO apt-get update
    $SUDO apt-get install -y curl
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

log "Cerco l'ultima release di OSV-Scanner per linux_${ARCH}..."
curl -fsSL "$API" -o "$TMP/release.json"
read -r TAG URL SUMS < <(python3 - "$TMP/release.json" "$ARCH" <<'PY'
import json, sys
dati = json.load(open(sys.argv[1]))
arch = sys.argv[2]
asset = {a["name"]: a["browser_download_url"] for a in dati.get("assets", [])}
binario = next((u for n, u in asset.items() if n.endswith(f"linux_{arch}")), "")
somme = next((u for n, u in asset.items() if "SHA256SUMS" in n.upper()), "-")
print(dati.get("tag_name", "?"), binario or "-", somme)
PY
)
if [[ "$URL" == "-" ]]; then
    err "Nessun binario linux_${ARCH} trovato nella release $TAG"
    exit 1
fi

NOME="$(basename "$URL")"
log "Scarico $NOME ($TAG)..."
curl -fsSL "$URL" -o "$TMP/$NOME"

# Verifica dell'impronta SHA-256, se la release pubblica il file delle somme
if [[ "$SUMS" != "-" ]]; then
    curl -fsSL "$SUMS" -o "$TMP/SHA256SUMS"
    if grep -q " \*\?$NOME\$" "$TMP/SHA256SUMS"; then
        if (cd "$TMP" && grep " \*\?$NOME\$" SHA256SUMS | sha256sum -c --status -); then
            ok "Impronta SHA-256 verificata"
        else
            err "Impronta SHA-256 NON corrispondente: file scartato, installazione annullata"
            exit 1
        fi
    else
        log "Impronta per $NOME non presente nel file delle somme: verifica saltata"
    fi
else
    log "La release non pubblica un file SHA256SUMS: verifica saltata"
fi

$SUDO install -m 755 "$TMP/$NOME" "$DEST"
ok "Installazione completata: $("$DEST" --version 2>/dev/null | head -n1)"
