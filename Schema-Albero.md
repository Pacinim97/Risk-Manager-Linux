# Schema ad albero – Risk-Manager-Linux v1

Versione 1.0.0 – 15/10/2026: tutti i moduli sono completati ✅
La versione successiva è nella cartella `Risk-Manager-Linux-v2`.

```markdown
Risk-Manager-Linux/
├── main.py                      ✅ CLI: --fase A|B|AB --target --da --a | --controlla [--installa | --installa-tutto]
│                                   blocca l'avvio su Windows, sudo controllato una volta, report PDF + TXT
├── config.py                    ✅ soglie RAM/CORE, parallelismo, check-box, fonti CVE, parametri scanner,
│                                   API key e credenziali da variabili d'ambiente
├── VERSION                      ✅ 1.0.0
├── CHANGELOG.md                 ✅ storia delle versioni
├── README.md                    ✅ guida completa: requisiti, installazione, uso, comandi, report, limiti
├── Schema-Albero.md             ✅ questo file
│
├── core/                        ✅ componenti condivisi
│   ├── __init__.py              ✅
│   ├── paths.py                 ✅ rileva pwd, crea ./report, nome file con timestamp
│   ├── runner.py                ✅ sottoprocessi senza shell, timeout, controllo sudo (sicuro anche su Windows)
│   ├── modelli.py               ✅ Finding / CVEInfo / Priorita / RisultatoScan / ContestoFase / stati di verifica
│   ├── sistema.py               ✅ sistema target fisso: Ubuntu Server 24.x (avviso se diverso)
│   ├── controllore.py           ✅ RAM/CORE → ok/stop, esecuzione parallela controllata
│   ├── aggregatore.py           ✅ unifica i risultati e somma le fonti
│   ├── checkbox.py              ✅ gruppi da max 3 + coda verso il report
│   └── validatore.py            ✅ validazione e normalizzazione finale
│
├── cve/                         ✅ pipeline CVE condivisa dalle due fasi
│   ├── __init__.py              ✅
│   ├── nvd_client.py            ✅ NVD API 2.0, cache e limiti di richiesta
│   ├── match.py                 ✅ finding → CVE ufficiali
│   ├── verifica.py              ✅ seconda verifica indipendente (dpkg + changelog Ubuntu)
│   ├── kev_epss.py              ✅ CISA KEV + EPSS
│   ├── spiegazione.py           ✅ spiegazione CVE e rimedio in italiano
│   └── priorita.py              ✅ griglia di priorità P1–P4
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
│       ├── lynis_scan.py        ✅ audit di hardening
│       ├── trivy_scan.py        ✅ vulnerabilità dei pacchetti di sistema
│       ├── osv_scan.py          ✅ dipendenze applicative (facoltativo)
│       └── grype_scan.py        ✅ seconda opinione sui pacchetti (facoltativo)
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
├── sh_facoltativi/              ✅ script di installazione dei tool facoltativi (voci avviso)
│   ├── install_grype.sh         ✅ installer ufficiale di Anchore
│   ├── install_osv_scanner.sh   ✅ release ufficiale GitHub + verifica SHA-256
│   ├── install_python_gvm.sh    ✅ apt python3-gvm (solo libreria, non il server Greenbone)
│   ├── install_nmap_vulners.sh  ✅ script NSE vulners, solo se manca
│   └── install_wpscan.sh        ✅ apt su Kali, gem su Ubuntu (richiede Ruby >= 3.3)
│
└── tuttireport/                 📁 raccolta manuale dei report prodotti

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
 └── --fase A | B | AB
       │
       ├── fase_a_esterna/fase_a.py          fase_b_interna/fase_b.py
       │     scanner: nmap, openvas, wpscan     scanner: lynis, trivy, osv, grype
       │
       └── blocchi comuni (core/ + cve/)
             1 scansione        (core/controllore.py: parallelo sotto controllo RAM/CPU)
             2 aggregazione     (core/aggregatore.py)
             3 match CVE        (cve/match.py → cve/nvd_client.py)
             4 verifica         (cve/verifica.py)
             5 KEV + EPSS       (cve/kev_epss.py)
             6 spiegazione e priorità (cve/spiegazione.py, cve/priorita.py)
             7 validazione, check-box e report
                 (core/validatore.py, core/checkbox.py, report_a|b.py → reporting/pdf_builder.py)
                 └──► ./report/report_fase_X_<timestamp>.pdf + .txt
```
