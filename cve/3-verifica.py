"""Verifica: seconda conferma indipendente della presenza di una CVE.

Per ogni finding conta le fonti che concordano:
  - i tool che l'hanno segnalato (finding.fonti);
  - il controllo locale sul package manager (se il finding riguarda questa macchina):
    il pacchetto e' installato con la stessa versione?
Inoltre cerca la CVE nel changelog del pacchetto installato: se compare, la distro
ha quasi certamente fatto il backport della patch e la CVE viene esclusa.

Esito:
  CONFERMATA      >= 2 fonti concordano e nessuna patch della distro trovata
  DA_VERIFICARE   una sola fonte (o nessun riscontro locale)
  NON_CONFERMATA  tutte le CVE del finding risultano patchate dalla distro

Limiti noti: Trivy e OSV-Scanner condividono in parte le stesse banche dati, quindi non
sono indipendenti al 100%; il nome del pacchetto del finding deve coincidere con quello
del package manager apt (i pacchetti sorgente con nome diverso restano DA_VERIFICARE).
"""
from __future__ import annotations

import gzip
import logging
from pathlib import Path
from typing import Iterable

from core.controllore import Controllore, esegui_parallelo
from core.modelli import Finding, StatoVerifica
from core.runner import esegui

log = logging.getLogger("risk_assessment")
_HOST_LOCALI = {"", "localhost", "127.0.0.1", "::1"}


def _versione_installata(pacchetto: str) -> str:
    """Versione installata localmente via dpkg ('' se il pacchetto non c'e')."""
    esito = esegui(["dpkg-query", "-W", "-f=${Version}", pacchetto], timeout=30)
    return esito.stdout.strip() if esito.ok else ""


def _changelog(pacchetto: str) -> str:
    """Testo del changelog Debian/Ubuntu del pacchetto (vuoto se non disponibile)."""
    base = Path("/usr/share/doc") / pacchetto
    for nome in ("changelog.Debian.gz", "changelog.gz"):
        percorso = base / nome
        if percorso.is_file():
            try:
                with gzip.open(percorso, "rt", errors="replace") as f:
                    return f.read()
            except OSError:
                return ""
    return ""


def _senza_epoch(versione: str) -> str:
    """'1:2.3-1' -> '2.3-1' (alcuni tool omettono l'epoch)."""
    prefisso, sep, resto = versione.partition(":")
    return resto if sep and prefisso.isdigit() else versione


def _versione_coincide(versione_finding: str, installata: str) -> bool:
    """Confronto esatto (epoch escluso): una sottostringa confermerebbe versioni diverse."""
    return bool(versione_finding and installata) and (
        _senza_epoch(versione_finding.strip()) == _senza_epoch(installata.strip())
    )


def verifica_finding(f: Finding) -> Finding:
    """Verifica un singolo finding e ne aggiorna stato ed extra['verifica']."""
    if not f.cve_ids:
        return f  # niente CVE da confermare (es. suggerimenti di hardening)

    note: list[str] = []
    locale = f.host in _HOST_LOCALI and bool(f.componente)
    installata, testo_changelog = "", ""
    if locale:
        installata = _versione_installata(f.componente)
        if installata:
            testo_changelog = _changelog(f.componente).upper()
            note.append(f"installato localmente: {installata}")
        else:
            note.append("pacchetto non trovato nel package manager locale")

    patchate = [c for c in f.cve_ids if c in testo_changelog] if testo_changelog else []
    if patchate:
        note.append(f"CVE citate nel changelog della distro (backport): {', '.join(patchate)}")
        f.extra["cve_patchate_distro"] = patchate
        f.cve_ids = [c for c in f.cve_ids if c not in patchate]
        f.cve_info = [i for i in f.cve_info if i.cve_id not in patchate]

    if not f.cve_ids:
        f.stato = StatoVerifica.NON_CONFERMATA
    else:
        fonti = len(f.fonti) + (1 if _versione_coincide(f.versione, installata) else 0)
        f.stato = StatoVerifica.CONFERMATA if fonti >= 2 else StatoVerifica.DA_VERIFICARE
        note.append(f"fonti concordanti: {fonti}")

    f.extra["verifica"] = note
    return f


def verifica_tutti(
    finding: Iterable[Finding],
    controllore: Controllore | None = None,
) -> list[Finding]:
    """Verifica tutti i finding in parallelo, sotto il controllo del controllore."""
    finding = list(finding)
    risultati = esegui_parallelo(verifica_finding, finding, controllore)
    out: list[Finding] = []
    for originale, risultato in zip(finding, risultati):
        if risultato is None:  # job saltato o fallito: resta da verificare
            originale.stato = StatoVerifica.DA_VERIFICARE
            originale.extra.setdefault("verifica", []).append("verifica non completata")
            out.append(originale)
        else:
            out.append(risultato)
    return out
