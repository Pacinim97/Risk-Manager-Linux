"""Risk assessment v1 (1.0.0) - punto di ingresso unico. Versione successiva: cartella Risk-Manager-Linux-v2.

Esempi (dalla cartella principale del progetto):
  sudo -E python3 main.py --fase A --target 203.0.113.10
  sudo -E python3 main.py --fase B
  sudo -E python3 main.py --fase AB --target 203.0.113.10     (due PDF separati)
  sudo -E python3 main.py --fase B --da 4                     (riprende dal blocco 4)
  python3 main.py --controlla                                 (verifica prerequisiti, non scansiona)
  python3 main.py --controlla --installa                      (e installa i mancanti con sh_obbligatori/)
  python3 main.py --controlla --installa-tutto                (anche i facoltativi con sh_facoltativi/)

`sudo -E` conserva le variabili d'ambiente (NVD_API_KEY, GVM_USER, ...): con un semplice
`sudo` verrebbero perse. I report finiscono in <pwd>/report/ in due formati: PDF e TXT
(il TXT si legge da terminale con `cat` o `less`).
Gira solo su Linux (Ubuntu 24.x per la Fase B). Scansiona solo sistemi di cui hai l'autorizzazione.
"""
from __future__ import annotations

import argparse
import importlib
import logging
import os
import pickle
import platform
import shutil
import subprocess
import sys
import textwrap
import urllib.error
import urllib.request
from pathlib import Path

N_BLOCCHI = 7
LARGHEZZA_TXT = 110          # colonne del report .txt
CARTELLA_SCRIPT = "sh_obbligatori"        # script install_<nome>.sh per i requisiti obbligatori (MANCA)
CARTELLA_FACOLTATIVI = "sh_facoltativi"   # script install_<nome>.sh per i requisiti facoltativi (avviso)

# voce di --controlla -> nome dello script: <cartella>/install_<nome>.sh
SCRIPT_PER_VOCE = {
    # obbligatori
    "reportlab (PDF)": "reportlab",
    "nmap": "nmap",
    "lynis": "lynis",
    "trivy": "trivy",
    "dpkg-query": "dpkg",
    # facoltativi
    "grype": "grype",
    "osv-scanner": "osv_scanner",
    "wpscan": "wpscan",
    "python-gvm (OpenVAS)": "python_gvm",
    "script nmap vulners": "nmap_vulners",
}
log = logging.getLogger("risk_assessment")


def _e_linux() -> bool:
    return platform.system() == "Linux"


def _e_root() -> bool:
    """True se gira come root; su sistemi senza geteuid (Windows) restituisce False."""
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


# --------------------------------------------------------------------------- argomenti

def leggi_argomenti(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Risk assessment: Fase A (esterna) e Fase B (interna) con report PDF.",
        epilog="Usa 'sudo -E' per conservare le variabili d'ambiente (NVD_API_KEY, GVM_USER, ...).",
    )
    parser.add_argument("--fase", type=str.upper, choices=["A", "B", "AB"],
                        help="A = esterna, B = interna, AB = entrambe in sequenza (due PDF)")
    parser.add_argument("--target", default="", help="host o IP da scansionare (Fase A)")
    parser.add_argument("--da", type=int, default=1, choices=range(1, N_BLOCCHI + 1), metavar="N",
                        help=f"blocco da cui partire (1-{N_BLOCCHI}); >1 riprende lo stato salvato")
    parser.add_argument("--a", type=int, default=N_BLOCCHI, choices=range(1, N_BLOCCHI + 1), metavar="N",
                        help=f"ultimo blocco da eseguire (1-{N_BLOCCHI})")
    parser.add_argument("--controlla", action="store_true",
                        help="verifica tool, librerie, configurazione e rete senza scansionare")
    parser.add_argument("--installa", action="store_true",
                        help=f"con --controlla: esegue senza chiedere gli script di {CARTELLA_SCRIPT}/ "
                             "per i requisiti obbligatori mancanti")
    parser.add_argument("--installa-tutto", action="store_true",
                        help=f"come --installa, ma esegue anche gli script di {CARTELLA_FACOLTATIVI}/ "
                             "per i tool facoltativi mancanti")
    arg = parser.parse_args(argv)

    if (arg.installa or arg.installa_tutto) and not arg.controlla:
        parser.error("--installa e --installa-tutto si usano insieme a --controlla")

    if not arg.controlla and not arg.fase:
        parser.error("serve --fase A|B|AB (oppure --controlla)")
    if arg.da > arg.a:
        parser.error(f"--da ({arg.da}) non puo' essere maggiore di --a ({arg.a})")
    if arg.fase and "A" in arg.fase and arg.da == 1 and not arg.target and not arg.controlla:
        parser.error("la Fase A dal blocco 1 richiede --target (host o IP)")
    return arg


# --------------------------------------------------------------------------- controlla

class Verifiche:
    """Raccoglie gli esiti di --controlla e li stampa come tabella."""

    def __init__(self) -> None:
        self.righe: list[tuple[str, str, str, str]] = []   # (ambito, voce, esito, nota)
        self.bloccanti = 0

    def aggiungi(self, ambito: str, voce: str, ok: bool, nota: str = "", obbligatorio: bool = True) -> None:
        if ok:
            esito = "OK"
        elif obbligatorio:
            esito = "MANCA"
            self.bloccanti += 1
        else:
            esito = "avviso"
        self.righe.append((ambito, voce, esito, nota))

    def stampa(self) -> None:
        larghezze = [max(len(r[i]) for r in self.righe) for i in range(3)]
        ambito_prec = ""
        for ambito, voce, esito, nota in self.righe:
            if ambito != ambito_prec:
                print(f"\n[{ambito}]")
                ambito_prec = ambito
            print(f"  {voce:<{larghezze[1]}}  {esito:<{larghezze[2]}}  {nota}")
        print()
        if not self.bloccanti:
            print("Esito: tutti i requisiti obbligatori sono presenti.")
        else:
            # Riepilogo in fondo: solo i MANCA, con cosa fare, cosi' si leggono senza scorrere
            mancanti = self.mancanti()
            larghezza = max(len(f"[{r[0]}] {r[1]}") for r in mancanti)
            print("=" * 70)
            print(f" DA SISTEMARE: {len(mancanti)} requisiti obbligatori mancanti")
            print("=" * 70)
            for ambito, voce, _, nota in mancanti:
                script = script_installazione(voce)
                if script:
                    nota = f"script: {script.parent.name}/{script.name}"
                print(f"  MANCA  {f'[{ambito}] {voce}':<{larghezza}}  {nota}")
            print("=" * 70)
            print("Gli 'avviso' sopra sono opzionali: la fase funziona anche senza.")

        facoltativi = [(r, s) for r in self.facoltativi() if (s := script_installazione(r[1]))]
        if facoltativi:
            larghezza = max(len(f"[{r[0]}] {r[1]}") for r, _ in facoltativi)
            print(f"\nTool facoltativi non installati, installabili con {CARTELLA_FACOLTATIVI}/:")
            for (ambito, voce, _, _), script in facoltativi:
                print(f"  avviso {f'[{ambito}] {voce}':<{larghezza}}  script: {script.parent.name}/{script.name}")

    def mancanti(self) -> list[tuple[str, str, str, str]]:
        return [r for r in self.righe if r[2] == "MANCA"]

    def facoltativi(self) -> list[tuple[str, str, str, str]]:
        return [r for r in self.righe if r[2] == "avviso"]


_CHIAVI_CONFIG = [
    "RAM_MIN_DISPONIBILE_PCT", "LOAD_MAX_PER_CORE", "MAX_WORKER", "ATTESA_CONTROLLORE_S", "ATTESA_MAX_S",
    "CHECKBOX_MAX_ELEMENTI", "TIMEOUT_DEFAULT_S", "CARTELLA_REPORT", "NVD_API_KEY", "WPSCAN_API_TOKEN",
    "NVD_URL", "KEV_URL", "EPSS_URL", "HTTP_TIMEOUT_S", "NVD_PAUSA_SENZA_KEY_S", "NVD_PAUSA_CON_KEY_S",
    "CVSS_CRITICO", "CVSS_ALTO", "CVSS_MEDIO", "EPSS_MOLTO_ALTO", "EPSS_ALTO",
    "SKIP_DIRS", "PERCORSI_OSV", "TIMEOUT_SCANNER_S",
    "NMAP_PORTE", "NMAP_EXTRA", "GVM_SOCKET", "GVM_USER", "GVM_PASSWORD", "GVM_SCAN_CONFIG_ID",
    "GVM_SCANNER_ID", "GVM_PORT_LIST_ID", "GVM_MIN_QOD", "GVM_POLL_S", "GVM_TIMEOUT_S",
    "WPSCAN_ENUMERATE", "HTTP_PROBE_TIMEOUT_S",
]

_MODULI_PROGETTO = [
    "core.paths", "core.runner", "core.modelli", "core.sistema", "core.controllore",
    "core.aggregatore", "core.checkbox", "core.validatore",
    "cve.nvd_client", "cve.match", "cve.verifica", "cve.kev_epss", "cve.spiegazione", "cve.priorita",
    "fase_a_esterna.fase_a", "fase_b_interna.fase_b",
]


def _modulo_presente(nome: str) -> bool:
    try:
        importlib.import_module(nome)
        return True
    except Exception:
        return False


def _raggiungibile(url: str) -> tuple[bool, str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "risk-assessment/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            return True, f"HTTP {r.status}"
    except urllib.error.HTTPError as exc:   # il server risponde: la rete funziona
        return exc.code < 500, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)[:60]


def _script_vulners() -> bool:
    return any(Path(p, "vulners.nse").is_file()
               for p in ("/usr/share/nmap/scripts", "/usr/local/share/nmap/scripts"))


def script_installazione(voce: str) -> Path | None:
    """Script install_<nome>.sh che risolve una voce, cercato in sh_obbligatori/ e sh_facoltativi/."""
    nome = SCRIPT_PER_VOCE.get(voce)
    if not nome:
        return None
    radice = Path(__file__).resolve().parent
    for cartella in (CARTELLA_SCRIPT, CARTELLA_FACOLTATIVI):
        script = radice / cartella / f"install_{nome}.sh"
        if script.is_file():
            return script
    return None


def _chiedi(domanda: str) -> bool:
    try:
        return input(domanda).strip().lower() in ("s", "si", "y", "yes")
    except EOFError:
        return False


def installa_mancanti(v: Verifiche, installa: bool, installa_tutto: bool) -> bool:
    """Propone (o esegue, con --installa / --installa-tutto) gli script per i requisiti mancanti.

    Prima gli obbligatori (MANCA), poi i facoltativi (avviso). True se ne ha eseguito almeno uno.
    """
    def raccogli(righe) -> list[Path]:
        return list(dict.fromkeys(s for _, voce, _, _ in righe if (s := script_installazione(voce))))

    obbligatori, facoltativi = raccogli(v.mancanti()), raccogli(v.facoltativi())
    if not obbligatori and not facoltativi:
        return False
    if not _e_linux() or not shutil.which("bash"):
        print("\nGli script di installazione funzionano solo su Linux (Ubuntu/Kali): lanciali dalla VM.")
        return False

    interattivo = sys.stdin.isatty()
    if not (interattivo or installa or installa_tutto):
        # nessuno a cui chiedere (es. lanciato da uno script): gli script sono gia' indicati sopra
        print("\nPer eseguire gli script: python3 main.py --controlla --installa        (solo obbligatori)\n"
              "                         python3 main.py --controlla --installa-tutto  (anche facoltativi)")
        return False
    da_eseguire: list[Path] = []

    if obbligatori:
        print("\nScript per i requisiti OBBLIGATORI mancanti:")
        for s in obbligatori:
            print(f"  - {s.parent.name}/{s.name}")
        if installa or installa_tutto:
            da_eseguire += obbligatori
        elif interattivo and _chiedi("Li eseguo adesso? Servono sudo e Internet [s/N] "):
            da_eseguire += obbligatori

    if facoltativi:
        print("\nScript per i tool FACOLTATIVI non installati:")
        for s in facoltativi:
            print(f"  - {s.parent.name}/{s.name}")
        if installa_tutto:
            da_eseguire += facoltativi
        elif not installa and interattivo:
            if _chiedi("Installo anche i facoltativi? [s/N] "):
                da_eseguire += facoltativi

    if not da_eseguire:
        print("\nNessuna installazione eseguita. Puoi lanciarli a mano: bash <cartella>/<script>.sh")
        return False

    falliti = []
    for s in da_eseguire:
        print(f"\n>>> Eseguo {s.name}")
        # bash esplicito: funziona anche se lo script non ha il permesso di esecuzione (es. copiato da Windows)
        esito = subprocess.run(["bash", str(s)], check=False)
        if esito.returncode != 0:
            print(f"<<< {s.name} terminato con errore (codice {esito.returncode})")
            falliti.append(s.name)
        else:
            print(f"<<< {s.name} completato")
    if falliti:
        print(f"\nScript con errori: {', '.join(falliti)}. Controlla l'output qui sopra.")
    return True


def controlla(fasi: str, installa: bool = False, installa_tutto: bool = False, ricontrollo: bool = False) -> int:
    v = Verifiche()
    radice = Path(__file__).resolve().parent

    # --- generale
    v.aggiungi("Generale", "sistema Linux", _e_linux(),
               "" if _e_linux() else f"rilevato {platform.system()}: esegui dalla VM Ubuntu o da Kali (WSL2)")
    v.aggiungi("Generale", "Python >= 3.10", sys.version_info >= (3, 10), sys.version.split()[0])
    try:
        sistema = dict(r.split("=", 1) for r in Path("/etc/os-release").read_text().splitlines() if "=" in r)
        distro = f"{sistema.get('ID', '').strip(chr(34))} {sistema.get('VERSION_ID', '').strip(chr(34))}"
        v.aggiungi("Generale", "Ubuntu 24.x", distro.startswith("ubuntu 24."), distro, obbligatorio=False)
    except OSError:
        v.aggiungi("Generale", "Ubuntu 24.x", False, "/etc/os-release non leggibile", obbligatorio=False)
    root = _e_root()
    v.aggiungi("Generale", "permessi sudo", root,
               "" if root else "servono per eseguire le fasi (sudo -E python3 main.py ...)", obbligatorio=False)

    # --- configurazione e moduli del progetto
    try:
        import config
        fuori_posto = Path(config.__file__).resolve().parent != radice
        mancanti = [k for k in _CHIAVI_CONFIG if not hasattr(config, k)]
        v.aggiungi("Progetto", "config.py nella radice", not fuori_posto, config.__file__)
        v.aggiungi("Progetto", "config.py completo", not mancanti,
                   f"mancano: {', '.join(mancanti[:6])}{' ...' if len(mancanti) > 6 else ''}" if mancanti else "")
    except Exception as exc:
        config = None
        v.aggiungi("Progetto", "config.py", False, f"non importabile: {exc}"[:80])

    for nome in _MODULI_PROGETTO:
        try:
            importlib.import_module(nome)
            v.aggiungi("Progetto", nome, True)
        except Exception as exc:
            v.aggiungi("Progetto", nome, False, f"{type(exc).__name__}: {exc}"[:80])

    v.aggiungi("Progetto", "reportlab (PDF)", _modulo_presente("reportlab"), "sudo apt install python3-reportlab")

    # --- risorse
    try:
        from core.controllore import carico_per_core, ram_disponibile_pct
        ram, carico = ram_disponibile_pct(), carico_per_core()
        soglia_ram = getattr(config, "RAM_MIN_DISPONIBILE_PCT", 20.0)
        soglia_load = getattr(config, "LOAD_MAX_PER_CORE", 1.5)
        v.aggiungi("Risorse", "RAM libera", ram >= soglia_ram, f"{ram:.0f}% (soglia {soglia_ram:.0f}%)", obbligatorio=False)
        v.aggiungi("Risorse", "carico per core", carico <= soglia_load, f"{carico:.2f} (soglia {soglia_load})", obbligatorio=False)
    except Exception as exc:
        v.aggiungi("Risorse", "RAM / CPU", False, str(exc)[:60], obbligatorio=False)

    # --- Fase A
    if "A" in fasi:
        v.aggiungi("Fase A", "nmap", bool(shutil.which("nmap")), "apt install nmap")
        v.aggiungi("Fase A", "script nmap vulners", _script_vulners(),
                   "senza: porte e versioni ma nessuna CVE da Nmap", obbligatorio=False)
        gvm_ok = _modulo_presente("gvm")
        v.aggiungi("Fase A", "python-gvm (OpenVAS)", gvm_ok,
                   "sudo apt install python3-gvm (oppure in un venv)", obbligatorio=False)
        if config is not None:
            credenziali = bool(getattr(config, "GVM_USER", "") and getattr(config, "GVM_PASSWORD", ""))
            v.aggiungi("Fase A", "GVM_USER / GVM_PASSWORD", credenziali,
                       "senza: OpenVAS viene saltato", obbligatorio=False)
            socket = getattr(config, "GVM_SOCKET", "")
            v.aggiungi("Fase A", "socket gvmd", bool(socket) and Path(socket).exists(), socket, obbligatorio=False)
            v.aggiungi("Fase A", "WPSCAN_API_TOKEN", bool(getattr(config, "WPSCAN_API_TOKEN", "")),
                       "serve solo se il target usa WordPress", obbligatorio=False)
        v.aggiungi("Fase A", "wpscan", bool(shutil.which("wpscan")), "serve solo per WordPress", obbligatorio=False)

    # --- Fase B
    if "B" in fasi:
        v.aggiungi("Fase B", "lynis", bool(shutil.which("lynis")), "apt install lynis")
        v.aggiungi("Fase B", "trivy", bool(shutil.which("trivy")), "vedi doc di installazione Trivy")
        v.aggiungi("Fase B", "osv-scanner", bool(shutil.which("osv-scanner")),
                   "copre le librerie applicative", obbligatorio=False)
        v.aggiungi("Fase B", "grype", bool(shutil.which("grype")), "seconda opinione sui pacchetti", obbligatorio=False)
        v.aggiungi("Fase B", "dpkg-query", bool(shutil.which("dpkg-query")), "serve alla verifica locale")

    # --- fonti CVE e rete
    if config is not None:
        chiave = bool(getattr(config, "NVD_API_KEY", ""))
        nota = "" if chiave else "senza chiave NVD e' molto lento (5 richieste / 30 s)"
        if not chiave and root and os.environ.get("SUDO_USER"):
            nota += "; con sudo usa 'sudo -E'"
        v.aggiungi("Fonti CVE", "NVD_API_KEY", chiave, nota, obbligatorio=False)
        for nome, chiave_url in (("NVD", "NVD_URL"), ("CISA KEV", "KEV_URL"), ("EPSS", "EPSS_URL")):
            url = getattr(config, chiave_url, "")
            ok, nota = _raggiungibile(url) if url else (False, f"{chiave_url} assente in config")
            v.aggiungi("Fonti CVE", f"rete verso {nome}", ok, nota, obbligatorio=False)

    # --- stati salvati (per --da)
    cartella = Path.cwd() / getattr(config, "CARTELLA_REPORT", "report")
    for fase in fasi:
        stato = cartella / f"stato_fase_{fase}.pkl"
        blocco = _ultimo_blocco(fase)
        nota = f"ultimo blocco completato: {blocco}" if blocco else "nessuno: si parte dal blocco 1"
        v.aggiungi("Stato salvato", f"Fase {fase}", stato.is_file(), nota, obbligatorio=False)

    v.stampa()
    if not ricontrollo and installa_mancanti(v, installa, installa_tutto):
        print("\n" + "#" * 70 + "\n# Nuovo controllo dopo l'installazione\n" + "#" * 70)
        importlib.invalidate_caches()   # rende visibili i moduli Python appena installati
        return controlla(fasi, ricontrollo=True)
    return 1 if v.bloccanti else 0


# --------------------------------------------------------------------------- esecuzione fasi

def _ultimo_blocco(fase: str) -> int:
    """Ultimo blocco completato secondo lo stato salvato (0 se assente o illeggibile)."""
    try:
        import config
        stato = Path.cwd() / config.CARTELLA_REPORT / f"stato_fase_{fase}.pkl"
        with open(stato, "rb") as f:
            return int(pickle.load(f).ultimo_blocco)   # file scritto da questo stesso programma
    except Exception:
        return 0


def _celle_a_capo(riga: list[str], larghezze: list[int]) -> list[str]:
    """Una riga di tabella, con le celle lunghe spezzate su piu' righe."""
    colonne = [textwrap.wrap(str(c), w) or [""] for c, w in zip(riga, larghezze)]
    altezza = max(len(c) for c in colonne)
    return [
        " | ".join((col[i] if i < len(col) else "").ljust(w) for col, w in zip(colonne, larghezze)).rstrip()
        for i in range(altezza)
    ]


def _tabella_txt(intestazioni: list[str], righe: list[list[str]]) -> list[str]:
    if not righe:
        return ["  Nessun dato."]
    n = len(intestazioni)
    naturali = [max([len(str(intestazioni[i]))] + [len(str(r[i])) for r in righe if i < len(r)]) for i in range(n)]
    disponibile = LARGHEZZA_TXT - 3 * (n - 1)
    # colonne piccole come sono, le lunghe si dividono lo spazio che resta
    larghezze = [min(w, max(len(str(intestazioni[i])), disponibile // n)) for i, w in enumerate(naturali)]
    avanzo = disponibile - sum(larghezze)
    while avanzo > 0:
        strette = [i for i in range(n) if larghezze[i] < naturali[i]]
        if not strette:
            break
        for i in strette:
            if avanzo == 0:
                break
            larghezze[i] += 1
            avanzo -= 1
    linee = _celle_a_capo([str(h) for h in intestazioni], larghezze)
    linee.append("-+-".join("-" * w for w in larghezze))
    for r in righe:
        linee += _celle_a_capo([str(c) for c in r] + [""] * (n - len(r)), larghezze)
    return linee


def scrivi_report_txt(fase: str, ctx) -> Path | None:
    """Versione testuale del report (stesse sezioni del PDF), accanto al PDF con estensione .txt."""
    if not ctx.report:
        return None
    if fase == "A":
        from fase_a_esterna import report_a as modulo
        titolo = f"Risk assessment - Fase A (esterna) - {ctx.target}"
    else:
        from fase_b_interna import report_b as modulo
        titolo = f"Risk assessment - Fase B (interna) - {ctx.sistema}"

    righe = ["=" * LARGHEZZA_TXT, titolo, f"Avvio: {ctx.avviata_il}", "=" * LARGHEZZA_TXT]
    for sezione in modulo.costruisci_sezioni(ctx):
        righe += ["", "", sezione["titolo"].upper(), "-" * len(sezione["titolo"])]
        for blocco in sezione["blocchi"]:
            tipo = blocco.get("tipo")
            if tipo == "paragrafo":
                for paragrafo in str(blocco.get("testo", "")).split("\n"):
                    righe += textwrap.wrap(paragrafo, LARGHEZZA_TXT) or [""]
                righe.append("")
            elif tipo == "elenco":
                for voce in blocco.get("voci", []):
                    righe += textwrap.wrap(str(voce), LARGHEZZA_TXT, initial_indent="  - ", subsequent_indent="    ")
                righe.append("")
            elif tipo == "tabella":
                righe += _tabella_txt(blocco["intestazioni"], blocco.get("righe", []))
                righe.append("")

    percorso = Path(ctx.report).with_suffix(".txt")
    percorso.write_text("\n".join(righe).rstrip() + "\n", encoding="utf-8")
    return percorso


def _riepilogo(fase: str, ctx) -> None:
    from core.modelli import Livello
    conteggio = {l: 0 for l in Livello}
    for f in ctx.finding:
        if f.priorita:
            conteggio[f.priorita.livello] += 1
    if any(conteggio.values()):
        print(f"Fase {fase}: " + "  ".join(f"{l.name}={n}" for l, n in conteggio.items()))
    if ctx.report:
        print(f"Fase {fase}: report PDF -> {ctx.report}")
        try:
            txt = scrivi_report_txt(fase, ctx)   # Path oppure None
            if txt is not None:
                print(f"Fase {fase}: report TXT -> {txt}   (leggilo con: cat {txt.name} oppure less {txt.name})")
        except Exception:   # il TXT e' un extra: un suo errore non deve far fallire la fase
            log.exception("Report TXT della Fase %s non generato", fase)


def esegui_fase(fase: str, arg: argparse.Namespace):
    if fase == "A":
        from fase_a_esterna import fase_a
        return fase_a.esegui(arg.target, arg.da, arg.a)
    from fase_b_interna import fase_b
    return fase_b.esegui(arg.da, arg.a)


def main(argv: list[str] | None = None) -> int:
    arg = leggi_argomenti(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")

    if arg.controlla:
        return controlla(arg.fase or "AB", installa=arg.installa, installa_tutto=arg.installa_tutto)

    if not _e_linux():
        print(f"Errore: sistema rilevato {platform.system()}. Il programma gira solo su Linux.\n"
              "  - Fase A: lanciala da una macchina Linux che raggiunge il target (es. Kali in WSL2)\n"
              "  - Fase B: lanciala dentro la VM Ubuntu da analizzare\n"
              "Usa 'python3 main.py --controlla' per verificare i prerequisiti.", file=sys.stderr)
        return 1

    if arg.target and arg.fase == "B":
        log.warning("--target viene ignorato dalla Fase B (scansione interna di questa macchina)")
    if arg.target and arg.da > 1:
        log.warning("--target ignorato: riprendendo dal blocco %d si usa il target dello stato salvato", arg.da)

    # Sudo controllato una volta sola all'inizio: con AB evita di scoprirlo dopo ore di Fase A
    if arg.da == 1:
        from core.runner import richiedi_root
        try:
            richiedi_root()
        except PermissionError as errore:
            print(f"Errore: {errore}", file=sys.stderr)
            return 1

    falliti: list[str] = []
    for fase in arg.fase:   # "A", "B" oppure "A" poi "B"
        log.info("===== Fase %s =====", fase)
        try:
            ctx = esegui_fase(fase, arg)
        except KeyboardInterrupt:
            fatto = _ultimo_blocco(fase)
            print(f"\nInterrotto. Fase {fase}: ultimo blocco completato {fatto or 'nessuno'}."
                  + (f" Per riprendere: --fase {fase} --da {fatto + 1}" if 0 < fatto < N_BLOCCHI else ""),
                  file=sys.stderr)
            return 130
        except (PermissionError, FileNotFoundError, ValueError) as errore:
            print(f"Errore Fase {fase}: {errore}", file=sys.stderr)
            falliti.append(fase)
            continue
        except Exception:   # errore inatteso: traccia completa, ma la fase successiva parte lo stesso
            log.exception("Errore inatteso nella Fase %s", fase)
            fatto = _ultimo_blocco(fase)
            if 0 < fatto < N_BLOCCHI:
                print(f"Fase {fase}: per riprendere dopo la correzione usa --fase {fase} --da {fatto + 1}",
                      file=sys.stderr)
            falliti.append(fase)
            continue
        _riepilogo(fase, ctx)

    if falliti:
        print(f"Fasi non completate: {', '.join(falliti)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
