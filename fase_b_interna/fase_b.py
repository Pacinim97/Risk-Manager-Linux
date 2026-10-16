"""Fase B (interna): orchestratore a blocchi numerati e ripetibili.

Blocchi:
  1 scansione (Lynis, Trivy, OSV-Scanner, Grype se presente) - in parallelo sotto il controllore
  2 aggregazione dei risultati
  3 match con le CVE ufficiali (NVD)
  4 verifica indipendente
  5 arricchimento KEV + EPSS
  6 spiegazione e priorita'
  7 validazione, check-box da 3 e report

Dopo ogni blocco lo stato viene salvato in <pwd>/report/stato_fase_B.pkl, quindi si puo'
rieseguire da un blocco qualsiasi:  python3 -m fase_b_interna.fase_b --da 4
Da lanciare dalla cartella principale del progetto, con sudo.
"""
from __future__ import annotations

import argparse
import logging
import pickle
from datetime import datetime
from pathlib import Path
from typing import Callable

from core import paths
from core.aggregatore import aggrega
from core.checkbox import CodaReport, a_gruppi
from core.controllore import esegui_parallelo
from core.modelli import ContestoFase, RisultatoScan
from core.runner import richiedi_root
from core.sistema import SISTEMA, avvisa_se_diverso
from core.validatore import valida
from cve import match, matrice, priorita, spiegazione, verifica

from . import report_b
from .scanner import grype_scan, lynis_scan, osv_scan, trivy_scan

log = logging.getLogger("risk_assessment")
FASE = "B"
SCANNER = (lynis_scan, trivy_scan, osv_scan, grype_scan)


def _file_stato() -> Path:
    return paths.cartella_report() / f"stato_fase_{FASE}.pkl"


def blocco_1_scansione(ctx: ContestoFase) -> None:
    risultati = esegui_parallelo(lambda modulo: modulo.scansiona(), SCANNER)
    ctx.risultati_scan = [
        r if r is not None else RisultatoScan(m.TOOL, saltato=True, nota="non eseguito (controllore o errore)")
        for m, r in zip(SCANNER, risultati)
    ]
    for r in ctx.risultati_scan:
        log.info("%s: %s", r.tool, f"saltato - {r.nota}" if r.saltato else f"{len(r.finding)} finding")


def blocco_2_aggregazione(ctx: ContestoFase) -> None:
    ctx.finding = aggrega([r.finding for r in ctx.risultati_scan if not r.saltato])


def blocco_3_match_cve(ctx: ContestoFase) -> None:
    ctx.finding = match.abbina(ctx.finding)


def blocco_4_verifica(ctx: ContestoFase) -> None:
    ctx.finding = verifica.verifica_tutti(ctx.finding)


def blocco_5_kev_epss(ctx: ContestoFase) -> None:
    ctx.finding = matrice.arricchisci(ctx.finding)   # cve/4-matrice.py: CISA KEV + EPSS


def blocco_6_spiegazione_priorita(ctx: ContestoFase) -> None:
    ctx.finding = priorita.assegna(spiegazione.spiega_tutti(ctx.finding))


def blocco_7_report(ctx: ContestoFase) -> None:
    ctx.finding, ctx.scartati = valida(ctx.finding)
    coda = CodaReport()
    for box in a_gruppi(ctx.finding):
        coda.invia(box)
    ctx.checkbox = coda.checkbox
    ctx.report = str(report_b.genera(ctx))
    log.info("Report salvato in %s", ctx.report)


BLOCCHI: list[tuple[int, str, Callable[[ContestoFase], None]]] = [
    (1, "Scansione", blocco_1_scansione),
    (2, "Aggregazione", blocco_2_aggregazione),
    (3, "Match CVE (NVD)", blocco_3_match_cve),
    (4, "Verifica indipendente", blocco_4_verifica),
    (5, "KEV + EPSS", blocco_5_kev_epss),
    (6, "Spiegazione e priorita'", blocco_6_spiegazione_priorita),
    (7, "Validazione, check-box e report", blocco_7_report),
]


def esegui(da: int = 1, a: int = len(BLOCCHI)) -> ContestoFase:
    """Esegue i blocchi da..a (inclusi). Con da > 1 riprende lo stato salvato."""
    avvisa_se_diverso()
    if da == 1:
        richiedi_root()
        ctx = ContestoFase(
            fase=FASE, sistema=SISTEMA.descrizione, avviata_il=datetime.now().isoformat(timespec="seconds")
        )
    else:
        stato = _file_stato()
        if not stato.is_file():
            raise FileNotFoundError(f"Nessuno stato salvato ({stato}): parti dal blocco 1")
        with open(stato, "rb") as f:
            ctx = pickle.load(f)  # file scritto da questo stesso programma

    for numero, nome, funzione in BLOCCHI:
        if not da <= numero <= a:
            continue
        log.info("Blocco %d/%d: %s", numero, len(BLOCCHI), nome)
        funzione(ctx)
        ctx.ultimo_blocco = numero
        with open(_file_stato(), "wb") as f:
            pickle.dump(ctx, f)
    return ctx


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fase B - risk assessment interno")
    parser.add_argument("--da", type=int, default=1, choices=range(1, len(BLOCCHI) + 1), help="blocco da cui partire")
    parser.add_argument("--a", type=int, default=len(BLOCCHI), choices=range(1, len(BLOCCHI) + 1), help="ultimo blocco")
    argomenti = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        risultato = esegui(argomenti.da, argomenti.a)
    except (PermissionError, FileNotFoundError) as errore:
        raise SystemExit(str(errore))
    if risultato.report:
        print(f"Report: {risultato.report}")
