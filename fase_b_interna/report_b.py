"""Report della Fase B: costruisce le sezioni e le passa al builder PDF condiviso.

Formato delle sezioni (letto da reporting/pdf_builder.py): lista di dict
  {"titolo": str, "blocchi": [blocco, ...]}      ogni sezione inizia su una nuova pagina
con blocchi di tre tipi:
  {"tipo": "paragrafo", "testo": str}
  {"tipo": "elenco",    "voci": [str, ...]}
  {"tipo": "tabella",   "intestazioni": [str, ...], "righe": [[str, ...], ...]}
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from core import paths
from core.modelli import ContestoFase, Finding, Livello
from cve import priorita

_MAX_CELLA = 90


def _taglia(testo: str, massimo: int = _MAX_CELLA) -> str:
    testo = " ".join(str(testo).split())
    return testo if len(testo) <= massimo else testo[: massimo - 3] + "..."


def _fmt(valore, formato: str = "{}") -> str:
    return "-" if valore is None else formato.format(valore)


def _sezione_riepilogo(ctx: ContestoFase) -> dict:
    conteggio = Counter(f.priorita.livello for f in ctx.finding if f.priorita)
    blocchi: list[dict] = [
        {"tipo": "paragrafo", "testo": f"Sistema analizzato: {ctx.sistema}. Avvio: {ctx.avviata_il}."},
        {"tipo": "tabella", "intestazioni": ["Priorita'", "Finding"],
         "righe": [[livello.value, str(conteggio.get(livello, 0))] for livello in Livello]},
        {"tipo": "tabella", "intestazioni": ["Scanner", "Esito", "Finding", "Note"],
         "righe": [[r.tool, "saltato" if r.saltato else "eseguito", str(len(r.finding)), _taglia(r.nota)]
                   for r in ctx.risultati_scan]},
    ]
    lynis = next((r for r in ctx.risultati_scan if r.tool == "lynis" and not r.saltato), None)
    if lynis and lynis.meta.get("hardening_index"):
        blocchi.append({"tipo": "paragrafo", "testo": f"Hardening index Lynis: {lynis.meta['hardening_index']}/100."})
    blocchi.append({"tipo": "paragrafo",
                    "testo": f"Finding validati: {len(ctx.finding)}. Scartati dalla validazione: {len(ctx.scartati)}."})
    return {"titolo": "Riepilogo", "blocchi": blocchi}


def _sezione_griglia(ctx: ContestoFase) -> dict:
    righe = [
        [r["priorita"].split(" - ")[0], _taglia(r["componente"], 30), _taglia(r["versione"], 18), _taglia(r["cve"], 30),
         _fmt(r["cvss"]), _fmt(r["epss"], "{:.0%}"), "si" if r["kev"] else "no", r["stato"], _taglia(r["azione"])]
        for r in priorita.griglia(ctx.finding)
    ]
    return {"titolo": "Griglia di priorita' di intervento", "blocchi": [
        {"tipo": "paragrafo", "testo": "P1 immediata, P2 alta, P3 media, P4 bassa. Ordinata dalla piu' urgente."},
        {"tipo": "tabella",
         "intestazioni": ["Prio", "Componente", "Versione", "CVE", "CVSS", "EPSS", "KEV", "Stato", "Azione"],
         "righe": righe},
    ]}


def _blocchi_finding(f: Finding) -> list[dict]:
    voci = [f"Priorita': {f.priorita.livello.value} - {f.priorita.motivo}",
            f"Fonti: {', '.join(sorted(f.fonti))}  |  Stato: {f.stato.value}"]
    voci += [str(n) for n in f.extra.get("verifica", [])]
    return [
        {"tipo": "paragrafo", "testo": f.titolo},
        {"tipo": "paragrafo", "testo": f.extra.get("spiegazione", "")},
        {"tipo": "elenco", "voci": voci},
    ]


def _sezione_dettaglio(ctx: ContestoFase) -> dict:
    blocchi: list[dict] = []
    omessi = 0
    for box in ctx.checkbox:
        da_mostrare = [f for f in box.finding if f.priorita and f.priorita.livello != Livello.P4]
        omessi += len(box.finding) - len(da_mostrare)
        if da_mostrare:
            blocchi.append({"tipo": "paragrafo", "testo": f"Gruppo {box.numero}"})
            for f in da_mostrare:
                blocchi += _blocchi_finding(f)
    if not blocchi:
        blocchi.append({"tipo": "paragrafo", "testo": "Nessun finding con priorita' P1-P3."})
    if omessi:
        blocchi.append({"tipo": "paragrafo",
                        "testo": f"{omessi} finding P4 non sono dettagliati qui: vedi la griglia di priorita'."})
    return {"titolo": "Dettaglio dei finding (P1-P3)", "blocchi": blocchi}


def _sezione_lynis(ctx: ContestoFase) -> dict:
    righe = [[f.extra.get("tipo", ""), f.extra.get("test_id", ""), _taglia(f.titolo, 70), _taglia(f.extra.get("soluzione") or "-")]
             for f in ctx.finding if f.fonte == "lynis"]
    if not righe:
        return {"titolo": "Hardening (Lynis)", "blocchi": [{"tipo": "paragrafo", "testo": "Nessun risultato Lynis."}]}
    return {"titolo": "Hardening (Lynis)", "blocchi": [
        {"tipo": "tabella", "intestazioni": ["Tipo", "Test", "Descrizione", "Soluzione"], "righe": righe}]}


def _sezione_note(ctx: ContestoFase) -> dict:
    voci: list[str] = []
    if any(f.extra.get("nvd_disponibile") is False for f in ctx.finding):
        voci.append("NVD non era raggiungibile: le CVE non sono state confrontate con la fonte ufficiale.")
    if any(f.extra.get("kev_epss_disponibili") is False for f in ctx.finding):
        voci.append("CISA KEV o EPSS non disponibili: le priorita' non ne tengono pienamente conto.")
    non_riconosciute = sorted({c for f in ctx.finding for c in f.extra.get("cve_non_riconosciute", [])})
    if non_riconosciute:
        voci.append("ID non riconosciuti da NVD e quindi esclusi: " + ", ".join(non_riconosciute))
    voci += [f"Scartato dalla validazione: {_taglia(f.titolo, 60)} ({'; '.join(m)})" for f, m in ctx.scartati]
    voci += [
        "Trivy e Grype usano banche dati in parte sovrapposte: due segnalazioni non sono due conferme indipendenti al 100%.",
        "OSV-Scanner copre le dipendenze applicative nei percorsi configurati, non i pacchetti di sistema.",
        "La verifica locale richiede che il nome del pacchetto coincida con quello di apt; altrimenti il finding resta da verificare.",
    ]
    return {"titolo": "Note e limiti", "blocchi": [{"tipo": "elenco", "voci": voci}]}


def costruisci_sezioni(ctx: ContestoFase) -> list[dict]:
    return [_sezione_riepilogo(ctx), _sezione_griglia(ctx), _sezione_dettaglio(ctx),
            _sezione_lynis(ctx), _sezione_note(ctx)]


def genera(ctx: ContestoFase) -> Path:
    """Rileva la pwd, crea ./report e salva il PDF della Fase B. Restituisce il percorso."""
    percorso = paths.percorso_report("B")   # rileva la pwd e crea <pwd>/report prima del salvataggio
    try:
        from reporting import pdf_builder
    except ImportError as errore:
        raise RuntimeError(
            "reporting/pdf_builder.py mancante: ripeti con --da 7 dopo averlo aggiunto"
        ) from errore
    pdf_builder.genera_pdf(percorso, f"Risk assessment - Fase B (interna) - {ctx.sistema}", costruisci_sezioni(ctx))
    return percorso
