# Risk-Manager-Linux
Un insieme di strumenti utili per il risk assessment di un device Linux.
Strumento a riga di comando che esegue in automatico il **risk assessment di una macchina Linux** (testato su Ubuntu Server 24.x). Incrocia più fonti di vulnerabilità, assegna a ogni problema un livello di **rischio = impatto × probabilità** e produce una tabella delle priorità di intervento, in PDF e in TXT.

> **Versione 1** (`VERSION` 1.0.x): riceve solo correzioni di bug e di sicurezza. Le novità sono in `Risk-Manager-Linux-v2`.
> ⚠️ Scansiona solo sistemi per cui hai un'autorizzazione scritta.
---

## Descrizione
Lo strumento esegue l'assessment da due punti diversi, in due fasi separate. La **Fase A (esterna)** si lancia da un'altra macchina della rete, ad esempio Kali: con Nmap e lo script `vulners`, OpenVAS/Greenbone e WPScan rileva le porte, i servizi e le versioni esposte e controlla le CVE dei servizi. La **Fase B (interna)** si lancia dentro la macchina analizzata: con Lynis, Trivy, OSV-Scanner e Grype esamina i pacchetti installati, le librerie e la configurazione.

Entrambe le fasi seguono gli stessi 7 blocchi. Prima la scansione, con gli scanner in parallelo e un controllo continuo di RAM e CPU. Poi l'aggregazione dei duplicati, il confronto con NVD e la verifica indipendente. Seguono l'arricchimento con CISA KEV ed EPSS, la spiegazione con l'assegnazione della priorità e infine il report. Lo stato viene salvato dopo ogni blocco, quindi con `--da N` si riprende dal punto voluto senza ripetere le scansioni.

---

## Come si calcola il rischio
Le CVE trovate vengono confrontate con **NVD** (impatto, CVSS), **CISA KEV** (sfruttamento reale) e **EPSS** (probabilità di sfruttamento).
Per ogni CVE: **impatto** = punteggio CVSS (da NVD); **probabilità** = presenza nel catalogo CISA KEV o punteggio EPSS. Il livello finale è dato dalla matrice:

| Impatto ↓ / Probabilità → | **Molto alta** (in KEV o EPSS ≥ 50%) | **Alta** (EPSS 10–50%) | **Bassa** (EPSS < 10% o n/d) |

| **Critico** (CVSS ≥ 9.0) | P1 | P1 | P2 |
| **Alto** (CVSS 7.0–8.9)  | P1 | P2 | P2 |
| **Medio** (CVSS 4.0–6.9) | P1 | P2 | P3 |
| **Basso** (CVSS < 4.0)   | P1 | P2 | P4 |

P1 = intervento immediato, P2 = alta, P3 = media, P4 = bassa. Casi particolari: CVE senza nessun punteggio → P3 (per non sottostimare); CVE già corretta dalla distribuzione (patch trovata nel changelog del pacchetto) → P4; problema senza CVE (es. avvisi Lynis) → livello dalla severità del tool. Le soglie si cambiano in `config.py` (`CVSS_*`, `EPSS_*`); la logica è in `cve/priorita.py`.

Ogni CVE passa anche da una **verifica indipendente**: è *confermata* se almeno due fonti concordano (es. Trivy + Grype, oppure tool + versione installata letta con `dpkg`), altrimenti resta *da verificare*.

---

## Requisiti
| Linux, Python ≥ 3.10, `sudo`  | A, B |  Obbligatorio | la Fase B assume Ubuntu 24.x (apt/dpkg) |
| `reportlab`                   | A, B |  Obbligatorio | genera il PDF (`apt install python3-reportlab`) |
| `nmap` + script NSE `vulners` | A |     Obbligatorio | `vulners` di solito è già incluso in Nmap |
| `lynis`, `trivy`              | B |     Obbligatorio | Trivy dal repository ufficiale di Aqua Security |
| OpenVAS + `python-gvm`        | A | non Obbligatorio | servizio `gvmd` attivo e raggiungibile via socket |
| `wpscan`                      | A | non Obbligatorio | usato solo se il target espone WordPress |
| `osv-scanner`, `grype`        | B | non Obbligatorio | dipendenze applicative / seconda fonte sui pacchetti |
| Accesso a Internet            | A, B |   Consigliato | NVD, KEV, EPSS e database di Trivy/Grype |

Le librerie Python vanno installate con **apt**, non con `sudo pip` (su Ubuntu 24.04 è bloccato, PEP 668).

---

## Installazione
```bash
git clone <url-del-repository> Risk-Manager-Linux
cd Risk-Manager-Linux
python3 main.py --controlla                  # cosa manca (non installa nulla)
python3 main.py --controlla --installa       # installa i requisiti obbligatori
python3 main.py --controlla --installa-tutto # anche i facoltativi
```

`--controlla` elenca ogni requisito come **OK**, **MANCA** (obbligatorio) o **avviso** (facoltativo) e, se trova lo script adatto, installa con quelli di `sh_obbligatori/` e `sh_facoltativi/` (si possono lanciare anche a mano: `bash sh_obbligatori/install_trivy.sh`). Esce con codice 1 se manca qualcosa di obbligatorio.

### Dati da inserire
Le credenziali si passano come **variabili d'ambiente** (mai nel codice):

| Variabile | Serve a | Se manca |

| `NVD_API_KEY`                    | interrogare NVD a velocità piena ([richiesta gratuita](https://nvd.nist.gov/developers/request-an-api-key))                                                                                 | NVD funziona, ma molto più lento |
| `GVM_USER`, `GVM_PASSWORD`       | usare OpenVAS                                                   | OpenVAS saltato |
| `GVM_SOCKET`, `GVM_PORT_LIST_ID` | socket e lista porte di gvmd                                    | valori predefiniti |
| `WPSCAN_API_TOKEN`               | vulnerabilità WordPress ([token gratuito](https://wpscan.com/)) | WPScan saltato |

```bash
export NVD_API_KEY="..."
export GVM_USER="admin" GVM_PASSWORD="..."
```

Lancia poi con **`sudo -E`**, che conserva queste variabili (un semplice `sudo` le cancella). Gli altri parametri (porte di Nmap, percorsi analizzati da OSV, timeout, soglie) sono in `config.py`.

---

## Uso
Dalla cartella del progetto:

```bash
# Fase A – dall'esterno, verso il server (es. da Kali)
sudo -E python3 main.py --fase A --target 192.168.1.26

# Fase B – dentro il server da analizzare
sudo -E python3 main.py --fase B

# Riprendere dal blocco 4 o rigenerare solo il report (blocco 7)
sudo -E python3 main.py --fase B --da 4
sudo -E python3 main.py --fase A --da 7
```

### Risultati
In `./report/` della cartella di lancio:

- `report_fase_<A|B>_<data>.pdf` – riepilogo, tabella **priorità / componente / CVE / CVSS / EPSS / KEV / stato / azione**, dettaglio dei finding P1–P3 con spiegazione e rimedio, superficie esposta (A) o hardening Lynis (B), note e limiti;
- `report_fase_<A|B>_<data>.txt` – stesso contenuto, da leggere con `cat` o `less` sul server;
- `stato_fase_<A|B>.pkl` – stato per la ripresa.

### Provare il sistema completo
Serve un ambiente di laboratorio isolato con:
1. una **VM Ubuntu Server 24.04** da analizzare (meglio se installata da ISO senza aggiornamenti, così ci sono vulnerabilità da trovare) su cui lanciare la Fase B;
2. una **macchina esterna** (es. Kali) nella stessa rete, con Nmap, da cui lanciare la Fase A verso l'IP della VM;
3. facoltativi: **Greenbone/OpenVAS** con `gvmd` attivo per la seconda fonte della Fase A, un **WordPress** sulla VM per vedere WPScan all'opera, la **chiave NVD** per non attendere.

---

## Struttura
```
Risk-Manager-Linux/
├── main.py              CLI: --fase A|B, --target, --da/--a, --controlla, --installa[-tutto]
├── config.py            soglie, parametri degli scanner, lettura delle variabili d'ambiente
├── core/                runner (sottoprocessi senza shell), controllo risorse, modelli dati,
│                        aggregazione, validazione, percorsi dei report
├── cve/                 NVD, match, verifica indipendente, KEV/EPSS, spiegazione, priorità
├── fase_a_esterna/      orchestratore e report Fase A; scanner/ nmap, openvas, wpscan
├── fase_b_interna/      orchestratore e report Fase B; scanner/ lynis, trivy, osv, grype
├── reporting/           builder PDF
├── sh_obbligatori/      install_reportlab, install_nmap, install_lynis, install_trivy
├── sh_facoltativi/      install_grype, install_osv_scanner, install_python_gvm,
│                        install_nmap_vulners, install_wpscan
├── README.md · Schema-Albero.md
```
---

## Limiti noti
- Fase B testata e pensata per **Ubuntu 24.x**, non per le altre distro.
- Trivy e Grype usano banche dati in parte sovrapposte: sono due segnalazioni non due conferme distinte.

---

## Sviluppi futuri
Già realizzati nella **v2** (`Risk-Manager-Linux-v2`): lati separati (`esterna.py` / `interna.py`) con blocco delle scansioni "esterne" verso se stessi, elenco dei target autorizzati, uscita JSON per l'integrazione con altri strumenti, rilevamento della distribuzione (Debian/Ubuntu, Red Hat/Fedora, SUSE, Arch).

Ancora da sviluppare:
- passaggio automatico dall'esterno all'interno: dopo la Fase A, esecuzione della Fase B sul target via SSH con chiave dedicata, e report unico che unisce le due viste;
- punteggio di rischio numerico (impatto × probabilità) accanto al livello P1–P4, ed esportazione CSV;
- confronto tra due assessment successivi (vulnerabilità nuove, risolte, peggiorate);
- report HTML interattivo e assessment pianificati.

---

## Riferimenti
- Rischio come impatto × probabilità: [NIST SP 800-30 Rev. 1](https://csrc.nist.gov/pubs/sp/800/30/r1/final)
- [CVSS – FIRST](https://www.first.org/cvss/) · [EPSS – FIRST](https://www.first.org/epss/) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NVD API](https://nvd.nist.gov/developers/vulnerabilities)
- Tool: [Nmap](https://nmap.org/) · [nmap-vulners](https://github.com/vulnersCom/nmap-vulners) · [Greenbone](https://greenbone.github.io/docs/) · [WPScan](https://github.com/wpscanteam/wpscan) · [Lynis](https://cisofy.com/lynis/) · [Trivy](https://trivy.dev) · [OSV-Scanner](https://google.github.io/osv-scanner/) · [Grype](https://github.com/anchore/grype) · [ReportLab](https://docs.reportlab.com/)