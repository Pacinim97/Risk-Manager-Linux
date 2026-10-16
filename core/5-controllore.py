"""Controllore: legge RAM (e CORE) e da' ok/stop al parallelismo.

Nessuna dipendenza esterna: usa /proc/meminfo e os.getloadavg().
"""
from __future__ import annotations

import logging
import os
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable, Iterable, TypeVar

import config

log = logging.getLogger("risk_assessment")
T = TypeVar("T")
R = TypeVar("R")


def ram_disponibile_pct() -> float:
    """% di RAM disponibile (MemAvailable / MemTotal)."""
    valori: dict[str, int] = {}
    with open("/proc/meminfo") as f:
        for riga in f:
            chiave, _, resto = riga.partition(":")
            valori[chiave] = int(resto.split()[0])
    totale = valori.get("MemTotal", 0)
    if not totale:
        return 100.0
    return 100.0 * valori.get("MemAvailable", valori.get("MemFree", 0)) / totale


def carico_per_core() -> float:
    """Load average a 1 minuto diviso per il numero di core."""
    return os.getloadavg()[0] / (os.cpu_count() or 1)


class Controllore:
    """Decide se si puo' avviare un nuovo job in parallelo."""

    def __init__(self, ram_min_pct: float | None = None, load_max: float | None = None):
        self.ram_min_pct = ram_min_pct if ram_min_pct is not None else config.RAM_MIN_DISPONIBILE_PCT
        self.load_max = load_max if load_max is not None else config.LOAD_MAX_PER_CORE

    def ok(self) -> bool:
        """True = OK al parallelismo, False = STOP."""
        ram, carico = ram_disponibile_pct(), carico_per_core()
        esito = ram >= self.ram_min_pct and carico <= self.load_max
        if not esito:
            log.info("Controllore STOP (RAM libera %.1f%%, load/core %.2f)", ram, carico)
        return esito

    def attendi_ok(self, attesa_max_s: int | None = None) -> bool:
        """Blocca finche' arriva l'OK. False se scade l'attesa massima."""
        limite = time.monotonic() + (attesa_max_s or config.ATTESA_MAX_S)
        while time.monotonic() < limite:
            if self.ok():
                return True
            time.sleep(config.ATTESA_CONTROLLORE_S)
        return False

    def max_worker(self) -> int:
        """Numero di worker consigliato: min(core, tetto in config)."""
        return max(1, min(os.cpu_count() or 1, config.MAX_WORKER))


def esegui_parallelo(
    funzione: Callable[[T], R],
    elementi: Iterable[T],
    controllore: Controllore | None = None,
) -> list[R | None]:
    """Applica `funzione` a ogni elemento in parallelo, sotto il controllo del controllore.

    Prima di sottomettere ogni job attende l'OK; se non arriva entro il tempo massimo
    il job viene saltato e il suo risultato resta None (l'ordine e' preservato).
    """
    controllore = controllore or Controllore()
    elementi = list(elementi)
    risultati: list[R | None] = [None] * len(elementi)
    futuri: dict[int, Future] = {}

    with ThreadPoolExecutor(max_workers=controllore.max_worker()) as pool:
        for i, el in enumerate(elementi):
            if not controllore.attendi_ok():
                log.warning("Job %d saltato: nessun OK dal controllore", i)
                continue
            futuri[i] = pool.submit(funzione, el)
        for i, fut in futuri.items():
            try:
                risultati[i] = fut.result()
            except Exception:  # un verificatore che fallisce non ferma gli altri
                log.exception("Job %d fallito", i)
    return risultati
