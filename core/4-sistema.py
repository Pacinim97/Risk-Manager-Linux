"""Sistema target: Ubuntu Server 24.x (fisso, nessuna scelta o rilevamento automatico).

Usato da cve/verifica.py e cve/spiegazione.py. Se un giorno cambia la distro basta
modificare le costanti qui sotto.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("risk_assessment")


@dataclass(frozen=True)
class InfoSistema:
    nome: str = "Ubuntu Server"
    version_id: str = "24.04"
    package_manager: str = "apt"
    ecosistema_osv: str = "Ubuntu:24.04"   # best effort: verificare il formato esatto nella doc OSV

    @property
    def descrizione(self) -> str:
        return f"{self.nome} {self.version_id}"


SISTEMA = InfoSistema()


def avvisa_se_diverso() -> None:
    """Solo un avviso nel log se la macchina non e' Ubuntu 24.x (non blocca nulla)."""
    percorso = Path("/etc/os-release")
    if not percorso.is_file():
        return
    dati = dict(
        riga.split("=", 1) for riga in percorso.read_text(errors="replace").splitlines() if "=" in riga
    )
    distro = dati.get("ID", "").strip('"').lower()
    versione = dati.get("VERSION_ID", "").strip('"')
    if distro != "ubuntu" or not versione.startswith("24."):
        log.warning("Attenzione: il progetto assume Ubuntu 24.x, rilevato %s %s", distro, versione)
