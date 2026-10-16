"""Scanner Nmap: porte aperte, versioni dei servizi e CVE suggerite dallo script 'vulners'.

Comando: nmap -sV -Pn --script vulners -oX - <target>
Lo script vulners 2.0 funziona anche senza API key. Le CVE derivano dal banner/versione del
servizio: su Ubuntu i backport delle patch generano falsi positivi, per questo i finding
vengono poi confrontati con OpenVAS (cve/verifica.py conta le fonti concordanti).
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

import config
from core.modelli import Finding, RisultatoScan
from core.runner import esegui, tool_disponibile

TOOL = "nmap"
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def parse_xml(testo: str, target: str) -> tuple[list[Finding], dict]:
    """Restituisce (finding, meta). meta contiene host, porte_aperte e servizi_web."""
    radice = ET.fromstring(testo)
    finding: list[Finding] = []
    meta: dict = {"host": target, "porte_aperte": [], "servizi_web": []}

    for host in radice.findall("host"):
        indirizzo = next(
            (a.get("addr", "") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), target
        )
        meta["host"] = indirizzo
        for porta in host.findall("./ports/port"):
            stato = porta.find("state")
            if stato is None or stato.get("state") != "open":
                continue
            numero, protocollo = int(porta.get("portid", "0")), porta.get("protocol", "tcp")
            serv = porta.find("service")
            attr = serv.attrib if serv is not None else {}
            nome, prodotto, versione = attr.get("name", ""), attr.get("product", ""), attr.get("version", "")
            meta["porte_aperte"].append({
                "porta": numero, "protocollo": protocollo, "servizio": nome,
                "prodotto": prodotto, "versione": versione,
            })
            if nome.startswith("http"):
                schema = "https" if attr.get("tunnel") == "ssl" or nome == "https" else "http"
                meta["servizi_web"].append(f"{schema}://{target}:{numero}")

            cve: set[str] = set()
            for script in porta.findall("script"):
                if script.get("id") == "vulners":
                    testo_script = script.get("output", "") + " " + " ".join(e.text or "" for e in script.iter("elem"))
                    cve |= {c.upper() for c in _CVE_RE.findall(testo_script)}
            etichetta = f"{prodotto or nome} {versione}".strip()
            for cve_id in sorted(cve):
                finding.append(Finding(
                    fonte=TOOL,
                    titolo=f"{etichetta}: {cve_id}",
                    componente=prodotto or nome,
                    versione=versione,
                    host=indirizzo,
                    porta=numero,
                    cve_ids=[cve_id],
                    extra={
                        "servizio": nome,
                        "protocollo": protocollo,
                        "classe": "servizio",
                        "soluzione": f"aggiornare il servizio {prodotto or nome} (porta {numero}) o limitarne l'esposizione",
                    },
                ))
    return finding, meta


def _comando(target: str, con_vulners: bool) -> list[str]:
    cmd = ["nmap", "-sV", "-Pn"]
    if con_vulners:
        cmd += ["--script", "vulners"]
    cmd += ["-oX", "-", *config.NMAP_EXTRA]
    if config.NMAP_PORTE:
        cmd += ["-p", config.NMAP_PORTE]
    return cmd + [target]


def scansiona(target: str) -> RisultatoScan:
    if not tool_disponibile("nmap"):
        return RisultatoScan(TOOL, saltato=True, nota="nmap non installato")

    nota = ""
    esito = esegui(_comando(target, True), timeout=config.TIMEOUT_SCANNER_S)
    if not esito.stdout.lstrip().startswith("<?xml") and "vulners" in (esito.stderr + esito.stdout).lower():
        nota = "script vulners non disponibile: scansione senza CVE (nmap --script-updatedb o reinstalla lo script)"
        esito = esegui(_comando(target, False), timeout=config.TIMEOUT_SCANNER_S)

    try:
        finding, meta = parse_xml(esito.stdout, target)
    except ET.ParseError:
        motivo = "timeout" if esito.scaduto else (esito.stderr.strip()[-200:] or "output non valido")
        return RisultatoScan(TOOL, saltato=True, nota=f"nmap senza output utilizzabile ({motivo})")
    return RisultatoScan(TOOL, finding=finding, meta=meta, nota=nota)
