"""Scanner Lynis: audit di hardening locale (richiede sudo).

Lynis non produce CVE ma warning e suggerimenti di configurazione. Qui diventano finding
senza CVE: warning -> severita' 'high', suggestion -> 'low'. Il test ID di Lynis finisce in
extra['test_id'] e il rimedio proposto in extra['soluzione'].
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import config
from core.modelli import Finding, RisultatoScan
from core.runner import esegui, tool_disponibile

TOOL = "lynis"


def _campi(valore: str) -> list[str]:
    """'ID|descrizione|dettaglio|soluzione|' -> ['ID', 'descrizione', 'dettaglio', 'soluzione']"""
    campi = [c.strip() for c in valore.split("|")]
    return campi + [""] * (4 - len(campi))


def parse_report(testo: str) -> tuple[list[Finding], dict]:
    """Estrae finding e metadati da /var/log/lynis-report.dat (o dal file indicato)."""
    finding: list[Finding] = []
    meta: dict = {}
    for riga in testo.splitlines():
        if "=" not in riga or riga.startswith("#"):
            continue
        chiave, _, valore = riga.partition("=")
        if chiave in ("warning[]", "suggestion[]"):
            test_id, descrizione, dettaglio, soluzione = _campi(valore)[:4]
            if not descrizione:
                continue
            e_warning = chiave == "warning[]"
            finding.append(Finding(
                fonte=TOOL,
                titolo=descrizione,
                severita="high" if e_warning else "low",
                extra={
                    "test_id": test_id,
                    "tipo": "warning" if e_warning else "suggestion",
                    "dettaglio": "" if dettaglio in ("-", "") else dettaglio,
                    "soluzione": "" if soluzione in ("-", "") else soluzione,
                },
            ))
        elif chiave in ("hardening_index", "lynis_version", "os_fullname"):
            meta[chiave] = valore.strip()
    return finding, meta


def scansiona() -> RisultatoScan:
    if not tool_disponibile("lynis"):
        return RisultatoScan(TOOL, saltato=True, nota="lynis non installato")

    with tempfile.TemporaryDirectory(prefix="lynis_") as tmp:
        report, log = Path(tmp) / "report.dat", Path(tmp) / "lynis.log"
        esito = esegui(
            ["lynis", "audit", "system", "--quick", "--no-colors", "--quiet",
             "--report-file", str(report), "--logfile", str(log)],
            timeout=config.TIMEOUT_SCANNER_S,
        )
        if not report.is_file():
            motivo = "timeout" if esito.scaduto else (esito.stderr.strip()[:200] or "report non prodotto")
            return RisultatoScan(TOOL, saltato=True, nota=f"lynis senza report ({motivo}); servono permessi sudo?")
        finding, meta = parse_report(report.read_text(errors="replace"))

    return RisultatoScan(TOOL, finding=finding, meta=meta)
