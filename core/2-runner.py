"""Esecuzione sicura di tool esterni (sottoprocessi, timeout, log)."""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass

import config

log = logging.getLogger("risk_assessment")


@dataclass
class Esito:
    comando: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    scaduto: bool = False            # True se interrotto per timeout
    non_trovato: bool = False        # True se il binario non esiste

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.scaduto and not self.non_trovato


def tool_disponibile(nome: str) -> bool:
    """True se il binario e' nel PATH."""
    return shutil.which(nome) is not None


def e_root() -> bool:
    """True se il processo gira con privilegi di root (sudo).

    os.geteuid esiste solo su Linux/Unix: su Windows restituisce False invece di andare in errore.
    """
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


def richiedi_root() -> None:
    """Interrompe con un messaggio chiaro se mancano i permessi sudo."""
    if not e_root():
        raise PermissionError(
            "Questa fase richiede permessi sudo. Riesegui con: sudo python3 main.py ..."
        )


def _testo(dati: bytes | str | None) -> str:
    """Converte l'output di un sottoprocesso in stringa (None -> '')."""
    if dati is None:
        return ""
    return dati.decode("utf-8", errors="replace") if isinstance(dati, bytes) else dati


def esegui(comando: list[str], timeout: int | None = None) -> Esito:
    """Esegue un comando SENZA shell e restituisce un Esito (non solleva eccezioni)."""
    timeout = timeout or config.TIMEOUT_DEFAULT_S
    log.info("Esecuzione: %s", " ".join(comando))
    try:
        p = subprocess.run(
            comando, capture_output=True, text=True, timeout=timeout, check=False
        )
        return Esito(comando, p.returncode, p.stdout, p.stderr)
    except FileNotFoundError:
        log.warning("Tool non trovato: %s", comando[0])
        return Esito(comando, 127, non_trovato=True)
    except subprocess.TimeoutExpired as exc:
        log.warning("Timeout dopo %ss: %s", timeout, comando[0])
        # con il timeout Python restituisce l'output parziale come bytes anche con text=True
        return Esito(comando, -1, stdout=_testo(exc.stdout), stderr=_testo(exc.stderr), scaduto=True)
