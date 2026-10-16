"""Configurazione globale del risk assessment.

Le chiavi API si leggono dalle variabili d'ambiente, mai scritte nel codice.
"""
import os

# --- Controllore risorse -------------------------------------------------
RAM_MIN_DISPONIBILE_PCT = 20.0   # sotto questa % di RAM libera -> STOP al parallelismo
LOAD_MAX_PER_CORE = 1.5          # load average (1 min) / core oltre cui -> STOP
MAX_WORKER = 4                   # tetto massimo di verificatori in parallelo
ATTESA_CONTROLLORE_S = 5         # pausa tra un controllo e il successivo
ATTESA_MAX_S = 300               # dopo questo tempo senza OK si rinuncia al job

# --- Check-box -------------------------------------------------------------
CHECKBOX_MAX_ELEMENTI = 3        # massimo di finding per gruppo prima dell'invio al report

# --- Esecuzione sottoprocessi ----------------------------------------------
TIMEOUT_DEFAULT_S = 900

# --- Report ----------------------------------------------------------------
CARTELLA_REPORT = "report"       # creata dentro la pwd

# --- API esterne (da variabili d'ambiente) -----------------------------------
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
WPSCAN_API_TOKEN = os.environ.get("WPSCAN_API_TOKEN", "")

# --- Fonti CVE (modificabili se cambiano gli endpoint) -----------------------
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
HTTP_TIMEOUT_S = 30
NVD_PAUSA_SENZA_KEY_S = 6.5      # limite NVD: 5 richieste / 30 s senza API key
NVD_PAUSA_CON_KEY_S = 0.7        # limite NVD: 50 richieste / 30 s con API key

# --- Soglie della griglia di priorita --------------------------------------
CVSS_CRITICO = 9.0
CVSS_ALTO = 7.0
CVSS_MEDIO = 4.0
EPSS_MOLTO_ALTO = 0.5            # >= 50% di probabilita di sfruttamento
EPSS_ALTO = 0.1                  # >= 10%

# --- Fase B (scansione interna) ----------------------------------------------
# directory escluse da Trivy e Grype quando scansionano /
SKIP_DIRS = ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/lib/docker", "/var/lib/containerd", "/snap"]
# directory in cui OSV-Scanner cerca lockfile di dipendenze applicative (pip, npm, ...)
PERCORSI_OSV = ["/opt", "/srv", "/var/www", "/home"]
TIMEOUT_SCANNER_S = 3600

# --- Fase A (scansione esterna) -----------------------------------------------
NMAP_PORTE = ""                  # es. "1-1024,8080"; vuoto = le 1000 porte piu' comuni di Nmap
NMAP_EXTRA = ["-T4"]
GVM_SOCKET = os.environ.get("GVM_SOCKET", "/run/gvmd/gvmd.sock")
GVM_USER = os.environ.get("GVM_USER", "")
GVM_PASSWORD = os.environ.get("GVM_PASSWORD", "")
GVM_SCAN_CONFIG_ID = "daba56c8-73ec-11df-a475-002264764cea"   # "Full and fast"
GVM_SCANNER_ID = "08b69003-5fc2-4037-a479-93b440211c73"       # "OpenVAS Default"
GVM_PORT_LIST_ID = os.environ.get("GVM_PORT_LIST_ID", "")     # vuoto = default di gvmd
GVM_MIN_QOD = 70                 # scarta i risultati con qualita' di rilevamento inferiore
GVM_POLL_S = 30
GVM_TIMEOUT_S = 4 * 3600
WPSCAN_ENUMERATE = "vp,vt"       # plugin e temi vulnerabili
HTTP_PROBE_TIMEOUT_S = 8
