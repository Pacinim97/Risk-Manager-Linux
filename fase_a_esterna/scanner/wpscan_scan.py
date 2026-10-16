"""Scanner WPScan: eseguito solo se sul target viene rilevato WordPress.

Serve un API token (variabile d'ambiente WPSCAN_API_TOKEN): senza token WPScan non riporta
vulnerabilita'. Il JSON elenca le CVE senza prefisso ("2023-1234"): qui vengono normalizzate.
Le vulnerabilita' senza CVE ricevono severita' 'high' perche' il componente e' noto come
vulnerabile nel database WPScan (finiscono in P3 invece che in P4).
"""
from __future__ import annotations

import json
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import config
from core.modelli import Finding, RisultatoScan
from core.runner import esegui, tool_disponibile

TOOL = "wpscan"
_FIRME_WP = ("wp-content", "wp-includes")


def rileva_wordpress(url: str) -> bool:
    """True se la pagina o /wp-login.php indicano WordPress."""
    def richiesta(u: str):
        req = urllib.request.Request(u, headers={"User-Agent": "risk-assessment/1.0"})
        return urllib.request.urlopen(req, timeout=config.HTTP_PROBE_TIMEOUT_S)

    try:
        with richiesta(url) as r:
            corpo = r.read(300_000).decode("utf-8", errors="replace").lower()
        if any(firma in corpo for firma in _FIRME_WP):
            return True
    except (urllib.error.URLError, OSError, ValueError):
        pass
    try:
        with richiesta(url.rstrip("/") + "/wp-login.php") as r:
            return r.status == 200
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _cve(riferimenti: dict) -> list[str]:
    ids = []
    for c in (riferimenti or {}).get("cve") or []:
        c = str(c).strip().upper()
        ids.append(c if c.startswith("CVE-") else f"CVE-{c}")
    return ids


def _da_componente(nome: str, versione: str, vulnerabilita: list, host: str, porta: int | None) -> list[Finding]:
    finding: list[Finding] = []
    for v in vulnerabilita or []:
        cve = _cve(v.get("references"))
        fix = v.get("fixed_in") or ""
        titolo = v.get("title") or "vulnerabilita nota"
        finding.append(Finding(
            fonte=TOOL,
            titolo=f"{nome}: {titolo}",
            componente=nome,
            versione=versione,
            host=host,
            porta=porta,
            severita="" if cve else "high",
            cve_ids=cve,
            extra={
                "classe": "wordpress",
                "fixed_in": fix,
                "soluzione": f"aggiornare {nome} alla versione {fix}" if fix else f"aggiornare o rimuovere {nome}",
            },
        ))
    return finding


def parse_json(dati: dict, host: str, porta: int | None) -> list[Finding]:
    """Core WordPress, plugin e temi (principale e altri)."""
    finding: list[Finding] = []
    versione = dati.get("version") or {}
    finding += _da_componente("wordpress", versione.get("number", ""), versione.get("vulnerabilities"), host, porta)

    temi = dict(dati.get("themes") or {})
    if dati.get("main_theme"):
        temi.setdefault(dati["main_theme"].get("slug", "tema-principale"), dati["main_theme"])
    for gruppo in (dati.get("plugins") or {}, temi):
        for slug, voce in gruppo.items():
            vers = (voce.get("version") or {}).get("number", "")
            finding += _da_componente(slug, vers, voce.get("vulnerabilities"), host, porta)
    return finding


def _scansiona_url(url: str, host: str) -> tuple[list[Finding], str]:
    porta = urlparse(url).port or (443 if url.startswith("https") else 80)
    with tempfile.TemporaryDirectory(prefix="wpscan_") as tmp:
        out = Path(tmp) / "wpscan.json"
        esito = esegui(
            ["wpscan", "--url", url, "--format", "json", "--output", str(out), "--no-banner",
             "--enumerate", config.WPSCAN_ENUMERATE, "--api-token", config.WPSCAN_API_TOKEN],
            timeout=config.TIMEOUT_SCANNER_S,
        )
        # WPScan esce con un codice diverso da 0 quando trova vulnerabilita': conta il JSON, non il codice
        if not out.is_file():
            return [], f"{url}: nessun output ({'timeout' if esito.scaduto else esito.stderr.strip()[-100:]})"
        try:
            return parse_json(json.loads(out.read_text()), host, porta), ""
        except ValueError:
            return [], f"{url}: output non valido"


def scansiona(urls: list[str], host: str) -> RisultatoScan:
    """urls: candidati web (da Nmap o di default); host: indirizzo di riferimento per i finding."""
    if not tool_disponibile("wpscan"):
        return RisultatoScan(TOOL, saltato=True, nota="wpscan non installato")
    wp = [u for u in dict.fromkeys(urls) if rileva_wordpress(u)]
    if not wp:
        return RisultatoScan(TOOL, saltato=True, nota="WordPress non rilevato")
    if not config.WPSCAN_API_TOKEN:
        return RisultatoScan(TOOL, saltato=True, nota="WordPress rilevato ma WPSCAN_API_TOKEN assente: senza token niente dati sulle vulnerabilita'")

    finding: list[Finding] = []
    errori: list[str] = []
    for url in wp:
        trovati, errore = _scansiona_url(url, host)
        finding += trovati
        if errore:
            errori.append(errore)
    return RisultatoScan(TOOL, finding=finding, meta={"url_wordpress": wp}, nota="; ".join(errori))
