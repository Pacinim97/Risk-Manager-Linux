# Schema ad albero – Risk-Manager-Linux v1

Versione 1.0.1 – 16/10/2026: tutti i moduli sono completati ✅
I file di `core/`, `cve/` e `fase_b_interna/scanner/` sono numerati nell'ordine in cui intervengono;
il codice li importa con il nome senza numero (vedi `core/__init__.py`).
La versione successiva è nella cartella `Risk-Manager-Linux-v2`.

```markdown
Risk-Manager-Linux/
├── main.py                      ✅ CLI: --fase A|B --target --da --a | --controlla [--installa | --installa-tutto]
│                                   blocca l'avvio su Windows, sudo controllato una volta, report PDF + TXT
├── config.py                    ✅ soglie RAM/CORE, parallelismo, check-box, fonti CVE, parametri scanner,
│                                   API key e credenziali da variabili d'ambiente
├── VERSION                      ✅ 1.0.1
├── README.md                    ✅ guida: requisiti, installazione, dati da inserire, uso, rischio, riferimenti
├── MANUALE-FUNZIONI.md          ✅ funzioni particolari dei moduli delle fasi esterna e interna
├── Schema-Albero.md             ✅ questo file
├── .gitignore                   ✅ file esclusi da Git
│
├── core/                        ✅ componenti condivisi
│   ├── __init__.py              ✅ rende importabili i file numerati (registra_numerati)
│   ├── 1-paths.py               ✅ rileva pwd, crea ./report, nome file con timestamp
│   ├── 2-runner.py              ✅ sottoprocessi senza shell, timeout, controllo sudo (sicuro anche su Windows)
│   ├── 3-modelli.py             ✅ Finding / CVEInfo / Priorita / RisultatoScan / ContestoFase / stati di verifica
│   ├── 4-sistema.py             ✅ sistema target fisso: Ubuntu Server 24.x (avviso se diverso)
│   ├── 5-controllore.py         ✅ RAM/CORE → ok/stop, esecuzione parallela controllata
│   ├── 6-aggregatore.py         ✅ unifica i risultati e somma le fonti
│   ├── 7-checkbox.py            ✅ gruppi da max 3 + coda verso il report
│   └── 8-validatore.py          ✅ validazione e normalizzazione finale
│
├── cve/                         ✅ pipeline CVE condivisa dalle due fasi
│   ├── __init__.py              ✅
│   ├── 1-nvd_client.py          ✅ NVD API 2.0, cache e limiti di richiesta
│   ├── 2-match.py               ✅ finding → CVE ufficiali
│   ├── 3-verifica.py            ✅ seconda verifica indipendente (dpkg + changelog Ubuntu)
│   ├── 4-matrice.py             ✅ CISA KEV + EPSS (probabilità di sfruttamento)
│   ├── 5-spiegazione.py         ✅ spiegazione CVE e rimedio in italiano
│   └── 6-priorita.py            ✅ griglia di priorità P1–P4
│
├── fase_a_esterna/              ✅ scansione esterna di un target
│   ├── __init__.py              ✅
│   ├── fase_a.py                ✅ orchestratore a 7 blocchi numerati e ripetibili
│   ├── report_a.py              ✅ sezioni del report: riepilogo, superficie esposta, griglia, dettaglio, note
│   └── scanner/
│       ├── __init__.py          ✅
│       ├── nmap_scan.py         ✅ porte, servizi e CVE via script vulners
│       ├── openvas_scan.py      ✅ via python-gvm (facoltativo)
│       └── wpscan_scan.py       ✅ solo se rileva WordPress (facoltativo)
│
├── fase_b_interna/              ✅ analisi interna della macchina
│   ├── __init__.py              ✅
│   ├── fase_b.py                ✅ orchestratore a 7 blocchi numerati e ripetibili
│   ├── report_b.py              ✅ sezioni del report: riepilogo, griglia, dettaglio, hardening, note
│   └── scanner/
│       ├── __init__.py          ✅
│       ├── 1-lynis_scan.py      ✅ audit di hardening
│       ├── 2-trivy_scan.py      ✅ vulnerabilità dei pacchetti di sistema
│       ├── 3-osv_scan.py        ✅ dipendenze applicative (facoltativo)
│       └── 4-grype_scan.py      ✅ seconda opinione sui pacchetti (facoltativo)
│
├── reporting/
│   ├── __init__.py              ✅
│   └── pdf_builder.py           ✅ builder PDF multipagina condiviso (A4 orizzontale)
│
├── sh_obbligatori/              ✅ script di installazione dei requisiti obbligatori (voci MANCA)
│   ├── install_reportlab.sh     ✅ apt python3-reportlab (attiva universe se serve)
│   ├── install_nmap.sh          ✅ apt nmap
│   ├── install_lynis.sh         ✅ apt lynis
│   └── install_trivy.sh         ✅ repository apt ufficiale di Aqua Security
│
└── sh_facoltativi/              ✅ script di installazione dei tool facoltativi (voci avviso)
    ├── install_grype.sh         ✅ installer ufficiale di Anchore
    ├── install_osv_scanner.sh   ✅ release ufficiale GitHub + verifica SHA-256
    ├── install_python_gvm.sh    ✅ apt python3-gvm (solo libreria, non il server Greenbone)
    ├── install_nmap_vulners.sh  ✅ script NSE vulners, solo se manca
    └── install_wpscan.sh        ✅ apt su Kali, gem su Ubuntu (richiede Ruby >= 3.3)

# creati a runtime, non fanno parte del codice:
./report/                        PDF, TXT e stati salvati (stato_fase_A.pkl, stato_fase_B.pkl)
                                 nella cartella da cui lanci main.py
__pycache__/                     cache di Python, si può cancellare
```

## Flusso di esecuzione

```text
main.py
 ├── --controlla ──► verifica requisiti ──► sh_obbligatori/ e sh_facoltativi/ (se mancano)
 │
 └── --fase A | B
       │
       ├── fase_a_esterna/fase_a.py          fase_b_interna/fase_b.py
       │     scanner: nmap, openvas, wpscan     scanner: lynis, trivy, osv, grype
       │
       └── blocchi comuni (core/ + cve/)
             1 scansione        (core/5-controllore.py: parallelo sotto controllo RAM/CPU)
             2 aggregazione     (core/6-aggregatore.py)
             3 match CVE        (cve/2-match.py → cve/1-nvd_client.py)
             4 verifica         (cve/3-verifica.py)
             5 KEV + EPSS       (cve/4-matrice.py)
             6 spiegazione e priorità (cve/5-spiegazione.py, cve/6-priorita.py)
             7 validazione, check-box e report
                 (core/8-validatore.py, core/7-checkbox.py, report_a|b.py → reporting/pdf_builder.py)
                 └──► ./report/report_fase_X_<timestamp>.pdf + .txt
```
