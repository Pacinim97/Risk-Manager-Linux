"""Scanner Trivy: vulnerabilita' dei pacchetti di sistema e delle librerie sull'host.

Comando: trivy rootfs --scanners vuln --format json (vedi la doc di 'trivy rootfs').
Al primo avvio Trivy scarica il proprio database delle vulnerabilita': serve rete.
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import config
from core.modelli import Finding, RisultatoScan
from core.runner import esegui, tool_disponibile

TOOL = "trivy"
_CLASSE_OS = "os-pkgs"


def _severita(valore: str) -> str:
    v = (valore or "").lower()
    return v if v in ("critical", "high", "medium", "low") else ""


def _soluzione(classe_os: bool, pacchetto: str, fix: str) -> str:
    """Vuoto = per i pacchetti di sistema con fix, il comando apt lo genera cve/spiegazione."""
    if classe_os:
        return "" if fix else "nessuna patch disponibile da Ubuntu: monitorare gli aggiornamenti di sicurezza (USN)"
    return f"aggiornare {pacchetto} alla versione {fix}" if fix else "nessuna versione corretta disponibile: monitorare"


def parse_json(dati: dict) -> list[Finding]:
    """Un finding per ogni coppia (pacchetto, vulnerabilita')."""
    finding: list[Finding] = []
    for risultato in dati.get("Results") or []:
        classe_os = risultato.get("Class") == _CLASSE_OS
        for v in risultato.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "")
            pacchetto = v.get("PkgName", "")
            fix = v.get("FixedVersion", "")
            finding.append(Finding(
                fonte=TOOL,
                titolo=f"{pacchetto}: {v.get('Title') or vid}",
                componente=pacchetto,
                versione=v.get("InstalledVersion", ""),
                severita=_severita(v.get("Severity", "")),
                cve_ids=[vid] if vid.upper().startswith("CVE-") else [],
                extra={
                    "id_vulnerabilita": vid,
                    "versione_fix": fix,
                    "target": risultato.get("Target", ""),
                    "classe": "os" if classe_os else "libreria",
                    "soluzione": _soluzione(classe_os, pacchetto, fix),
                },
            ))
    return finding


def scansiona() -> RisultatoScan:
    if not tool_disponibile("trivy"):
        return RisultatoScan(TOOL, saltato=True, nota="trivy non installato")

    with tempfile.TemporaryDirectory(prefix="trivy_") as tmp:
        out = Path(tmp) / "trivy.json"
        cmd = ["trivy", "rootfs", "--scanners", "vuln", "--format", "json", "--output", str(out), "--quiet"]
        for d in config.SKIP_DIRS:
            cmd += ["--skip-dirs", d]
        esito = esegui(cmd + ["/"], timeout=config.TIMEOUT_SCANNER_S)
        if not out.is_file():
            motivo = "timeout" if esito.scaduto else (esito.stderr.strip()[-200:] or "output non prodotto")
            return RisultatoScan(TOOL, saltato=True, nota=f"trivy senza output ({motivo})")
        try:
            dati = json.loads(out.read_text())
        except ValueError:
            return RisultatoScan(TOOL, saltato=True, nota="output di trivy non valido")

    return RisultatoScan(TOOL, finding=parse_json(dati), meta={"artifact": dati.get("ArtifactName", "/")})
