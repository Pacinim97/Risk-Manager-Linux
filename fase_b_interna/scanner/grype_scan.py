"""Adapter opzionale Grype: seconda opinione sui pacchetti di sistema dell'host.

Comando: grype dir:/ -o json. Viene eseguito solo se grype e' installato; altrimenti la fase
prosegue senza. Con Trivy copre gli stessi pacchetti con banche dati diverse, il che rende
la verifica incrociata delle CVE (cve/verifica.py) piu' solida.
"""
from __future__ import annotations

import json

import config
from core.modelli import Finding, RisultatoScan
from core.runner import esegui, tool_disponibile

TOOL = "grype"
_SEVERITA = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "low"}


def parse_json(dati: dict) -> list[Finding]:
    finding: list[Finding] = []
    for m in dati.get("matches") or []:
        vuln, art = m.get("vulnerability") or {}, m.get("artifact") or {}
        vid, nome = vuln.get("id", ""), art.get("name", "")
        fix = ", ".join((vuln.get("fix") or {}).get("versions") or [])
        classe_os = art.get("type") == "deb"
        if classe_os:
            soluzione = "" if fix else "nessuna patch disponibile da Ubuntu: monitorare gli aggiornamenti di sicurezza (USN)"
        else:
            soluzione = f"aggiornare {nome} alla versione {fix}" if fix else "nessuna versione corretta disponibile: monitorare"
        finding.append(Finding(
            fonte=TOOL,
            titolo=f"{nome}: {vid}",
            componente=nome,
            versione=art.get("version", ""),
            severita=_SEVERITA.get((vuln.get("severity") or "").lower(), ""),
            cve_ids=[vid] if vid.upper().startswith("CVE-") else [],
            extra={
                "id_vulnerabilita": vid,
                "versione_fix": fix,
                "classe": "os" if classe_os else "libreria",
                "soluzione": soluzione,
            },
        ))
    return finding


def scansiona() -> RisultatoScan:
    if not tool_disponibile("grype"):
        return RisultatoScan(TOOL, saltato=True, nota="grype non installato (opzionale)")

    cmd = ["grype", "dir:/", "-o", "json", "-q"]
    for d in config.SKIP_DIRS:
        cmd += ["--exclude", d]
    esito = esegui(cmd, timeout=config.TIMEOUT_SCANNER_S)
    if not esito.stdout.strip():
        motivo = "timeout" if esito.scaduto else (esito.stderr.strip()[-200:] or "nessun output")
        return RisultatoScan(TOOL, saltato=True, nota=f"grype senza output ({motivo})")
    try:
        return RisultatoScan(TOOL, finding=parse_json(json.loads(esito.stdout)))
    except ValueError:
        return RisultatoScan(TOOL, saltato=True, nota="output di grype non valido")
