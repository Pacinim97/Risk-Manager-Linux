"""Scanner OSV-Scanner: dipendenze applicative (pip, npm, ...) trovate nei lockfile sull'host.

Nota: OSV-Scanner estrae i pacchetti di sistema (dpkg) solo scansionando immagini container,
non una directory dell'host. Per questo qui copre le librerie applicative nei percorsi di
config.PERCORSI_OSV; i pacchetti di sistema sono coperti da Trivy (e da Grype, se presente).

Codici di uscita: 0 = nessuna vulnerabilita', 1 = vulnerabilita' trovate, altri = errore
(128 = nessun pacchetto trovato nel percorso).
"""
from __future__ import annotations

import json
from pathlib import Path

import config
from core.modelli import Finding, RisultatoScan
from core.runner import esegui, tool_disponibile

TOOL = "osv-scanner"


def parse_json(dati: dict) -> list[Finding]:
    finding: list[Finding] = []
    for risultato in dati.get("results") or []:
        sorgente = (risultato.get("source") or {}).get("path", "")
        for pkg in risultato.get("packages") or []:
            info = pkg.get("package") or {}
            nome, versione = info.get("name", ""), info.get("version", "")
            for vuln in pkg.get("vulnerabilities") or []:
                ids = [vuln.get("id", ""), *(vuln.get("aliases") or [])]
                finding.append(Finding(
                    fonte=TOOL,
                    titolo=f"{nome}: {vuln.get('summary') or vuln.get('id', '')}",
                    componente=nome,
                    versione=versione,
                    cve_ids=sorted({i for i in ids if i.upper().startswith("CVE-")}),
                    extra={
                        "id_vulnerabilita": vuln.get("id", ""),
                        "ecosistema": info.get("ecosystem", ""),
                        "sorgente": sorgente,
                        "classe": "libreria",
                        "soluzione": f"aggiornare {nome} alla versione corretta indicata dall'advisory",
                    },
                ))
    return finding


def scansiona() -> RisultatoScan:
    if not tool_disponibile("osv-scanner"):
        return RisultatoScan(TOOL, saltato=True, nota="osv-scanner non installato")

    finding: list[Finding] = []
    percorsi_ok, errori = [], []
    for percorso in config.PERCORSI_OSV:
        if not Path(percorso).is_dir():
            continue
        esito = esegui(
            ["osv-scanner", "scan", "source", "-r", "--format", "json", percorso],
            timeout=config.TIMEOUT_SCANNER_S,
        )
        if esito.returncode in (0, 1) and esito.stdout.strip():
            try:
                finding += parse_json(json.loads(esito.stdout))
                percorsi_ok.append(percorso)
            except ValueError:
                errori.append(f"{percorso}: output non valido")
        elif esito.returncode != 128:  # 128 = nessun lockfile: non e' un errore
            errori.append(f"{percorso}: {'timeout' if esito.scaduto else esito.stderr.strip()[-120:]}")

    nota = "; ".join(errori)
    if not percorsi_ok and errori:
        return RisultatoScan(TOOL, saltato=True, nota=nota)
    return RisultatoScan(TOOL, finding=finding, meta={"percorsi_scansionati": percorsi_ok}, nota=nota)
