"""Scanner OpenVAS/Greenbone via python-gvm (protocollo GMP su socket Unix).

Prerequisiti: gvmd attivo, `pip install python-gvm`, variabili d'ambiente GVM_USER e
GVM_PASSWORD (e GVM_SOCKET se il socket non e' /run/gvmd/gvmd.sock). Target e task creati
restano in Greenbone, cosi' il report resta consultabile anche dall'interfaccia web.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime
from pathlib import Path

import config
from core.modelli import Finding, RisultatoScan

log = logging.getLogger("risk_assessment")
TOOL = "openvas"
_STATI_FALLITI = {"Stopped", "Interrupted", "Stop Requested"}


def _severita(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


def parse_report(radice) -> list[Finding]:
    """Estrae i finding da un report GMP (compatibile con ElementTree e lxml).

    I risultati con severita' 0 (livello 'Log', solo informativi) vengono ignorati.
    """
    finding: list[Finding] = []
    for ris in radice.iter("result"):
        nvt = ris.find("nvt")
        if nvt is None:
            continue
        try:
            cvss = float(ris.findtext("severity") or 0)
        except ValueError:
            cvss = 0.0
        if cvss <= 0:
            continue

        host_el = ris.find("host")
        host = (host_el.text or "").strip() if host_el is not None else ""
        prima = (ris.findtext("port") or "").split("/")[0]
        nome = (ris.findtext("name") or nvt.findtext("name") or "").strip()
        cve = sorted({r.get("id", "").upper() for r in nvt.iter("ref") if r.get("type", "").lower() == "cve"})
        soluzione = " ".join((nvt.findtext("solution") or "").split())[:300]
        finding.append(Finding(
            fonte=TOOL,
            titolo=nome,
            host=host,
            porta=int(prima) if prima.isdigit() else None,
            severita=_severita(cvss),
            cve_ids=cve,
            extra={
                "oid": nvt.get("oid", ""),
                "cvss_openvas": cvss,
                "qod": ris.findtext("qod/value") or "",
                "porta_testo": ris.findtext("port") or "",
                "classe": "servizio",
                "soluzione": soluzione,
            },
        ))
    return finding


def _attendi(gmp, task_id: str) -> None:
    limite = time.monotonic() + config.GVM_TIMEOUT_S
    while time.monotonic() < limite:
        task = gmp.get_task(task_id)
        stato = task.findtext("task/status") or ""
        log.info("OpenVAS: stato task %s (%s%%)", stato, task.findtext("task/progress") or "?")
        if stato == "Done":
            return
        if stato in _STATI_FALLITI:
            raise RuntimeError(f"task terminato con stato {stato}")
        time.sleep(config.GVM_POLL_S)
    raise TimeoutError("timeout in attesa del completamento del task")


def scansiona(target: str) -> RisultatoScan:
    if not (config.GVM_USER and config.GVM_PASSWORD):
        return RisultatoScan(TOOL, saltato=True, nota="GVM_USER/GVM_PASSWORD non impostate")
    try:
        from gvm.connections import UnixSocketConnection
        from gvm.transforms import EtreeCheckCommandTransform
        try:
            from gvm.protocols.gmp import GMP
        except ImportError:  # versioni piu' vecchie di python-gvm
            from gvm.protocols.gmp import Gmp as GMP
    except ImportError:
        return RisultatoScan(TOOL, saltato=True, nota="python-gvm non installato (pip install python-gvm)")
    if not Path(config.GVM_SOCKET).exists():
        return RisultatoScan(TOOL, saltato=True, nota=f"socket gvmd non trovato: {config.GVM_SOCKET}")

    try:
        with GMP(UnixSocketConnection(path=config.GVM_SOCKET), transform=EtreeCheckCommandTransform()) as gmp:
            gmp.authenticate(config.GVM_USER, config.GVM_PASSWORD)
            nome = f"ra_{target}_{datetime.now():%Y%m%d_%H%M%S}"
            opzioni = {"port_list_id": config.GVM_PORT_LIST_ID} if config.GVM_PORT_LIST_ID else {}
            id_target = gmp.create_target(name=nome, hosts=[target], **opzioni).get("id")
            id_task = gmp.create_task(
                name=nome, config_id=config.GVM_SCAN_CONFIG_ID, target_id=id_target, scanner_id=config.GVM_SCANNER_ID
            ).get("id")
            id_report = gmp.start_task(id_task).findtext("report_id")
            _attendi(gmp, id_task)
            report = gmp.get_report(
                id_report, filter_string=f"rows=-1 min_qod={config.GVM_MIN_QOD}",
                ignore_pagination=True, details=True,
            )
            return RisultatoScan(TOOL, finding=parse_report(report), meta={"task": nome, "report_id": id_report})
    except Exception as errore:  # connessione, credenziali, task fallito, timeout
        return RisultatoScan(TOOL, saltato=True, nota=f"OpenVAS: {errore}"[:300])
