"""Report della Fase A: costruisce le sezioni e le passa al builder PDF condiviso.

Griglia di priorita' e dettaglio dei finding sono gli stessi della Fase B: qui si riusano le
funzioni di fase_b_interna/report_b.py (stesso formato di sezioni, vedi la sua docstring).
Specifici della Fase A: il riepilogo con il target, la superficie esposta e le note.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from core import paths
from core.modelli import ContestoFase, Livello
from fase_b_interna.report_b import _sezione_dettaglio, _sezione_griglia, _taglia


def _sezione_riepilogo(ctx: ContestoFase) -> dict:
    conteggio = Counter(f.priorita.livello for f in ctx.finding if f.priorita)
    return {"titolo": "Riepilogo", "blocchi": [
        {"tipo": "paragrafo", "testo": f"Bersaglio: {ctx.target}. Avvio: {ctx.avviata_il}."},
        {"tipo": "tabella", "intestazioni": ["Priorita'", "Finding"],
         "righe": [[livello.value, str(conteggio.get(livello, 0))] for livello in Livello]},
        {"tipo": "tabella", "intestazioni": ["Scanner", "Esito", "Finding", "Note"],
         "righe": [[r.tool, "saltato" if r.saltato else "eseguito", str(len(r.finding)), _taglia(r.nota)]
                   for r in ctx.risultati_scan]},
        {"tipo": "paragrafo",
         "testo": f"Finding validati: {len(ctx.finding)}. Scartati dalla validazione: {len(ctx.scartati)}."},
    ]}


def _sezione_superficie(ctx: ContestoFase) -> dict:
    nmap = next((r for r in ctx.risultati_scan if r.tool == "nmap" and not r.saltato), None)
    if nmap is None:
        return {"titolo": "Superficie esposta", "blocchi": [
            {"tipo": "paragrafo", "testo": "Nmap non eseguito: elenco delle porte non disponibile."}]}
    porte = nmap.meta.get("porte_aperte", [])
    if not porte:
        return {"titolo": "Superficie esposta", "blocchi": [
            {"tipo": "paragrafo", "testo": "Nessuna porta aperta rilevata tra quelle scansionate."}]}
    return {"titolo": "Superficie esposta", "blocchi": [
        {"tipo": "paragrafo", "testo": f"Host {nmap.meta.get('host', ctx.target)}: {len(porte)} porte aperte."},
        {"tipo": "tabella", "intestazioni": ["Porta", "Proto", "Servizio", "Prodotto", "Versione"],
         "righe": [[str(p["porta"]), p["protocollo"], p["servizio"], _taglia(p["prodotto"], 30), _taglia(p["versione"], 30)]
                   for p in porte]},
    ]}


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
        "Le CVE di Nmap derivano dal banner e dalla versione del servizio: su Ubuntu i backport delle patch producono falsi positivi.",
        "I finding visti da un solo scanner restano 'da verificare'; quelli confermati da Nmap e OpenVAS insieme sono 'confermati'.",
        "La scansione esterna non permette il controllo locale del pacchetto (changelog Ubuntu): per questo serve la Fase B.",
        "OpenVAS: risultati filtrati per qualita' di rilevamento minima e livello 'Log' escluso; WPScan eseguito solo se rileva WordPress e solo con API token.",
    ]
    return {"titolo": "Note e limiti", "blocchi": [{"tipo": "elenco", "voci": voci}]}


def costruisci_sezioni(ctx: ContestoFase) -> list[dict]:
    return [_sezione_riepilogo(ctx), _sezione_superficie(ctx), _sezione_griglia(ctx),
            _sezione_dettaglio(ctx), _sezione_note(ctx)]


def genera(ctx: ContestoFase) -> Path:
    """Rileva la pwd, crea ./report e salva il PDF della Fase A. Restituisce il percorso."""
    percorso = paths.percorso_report("A")   # rileva la pwd e crea <pwd>/report prima del salvataggio
    try:
        from reporting import pdf_builder
    except ImportError as errore:
        raise RuntimeError(
            "reporting/pdf_builder.py mancante: ripeti con --da 7 dopo averlo aggiunto"
        ) from errore
    pdf_builder.genera_pdf(percorso, f"Risk assessment - Fase A (esterna) - {ctx.target}", costruisci_sezioni(ctx))
    return percorso
