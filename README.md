# Risk-Manager-Linux
A set of tools useful for risk assessment of a Linux device

> **Questa è la v1** (cartella `Risk-Manager-Linux`, file `VERSION` = 1.0.x). È la versione di base: non riceve più novità, ma solo correzioni di bug e di sicurezza. La versione successiva è nella cartella `Risk-Manager-Linux-v2`: separa lato esterno e lato interno (`esterna.py` / `interna.py`) e aggiunge target autorizzati e uscita JSON. Le differenze sono elencate in `CHANGELOG.md`.

Strumento a riga di comando per il risk assessment di un server **Ubuntu Server 24.x**, in due fasi:

- **Fase A – esterna**: scansiona un host dalla rete (Nmap, OpenVAS, WPScan) e vede cosa è esposto.
- **Fase B – interna**: analizza la macchina su cui gira (Lynis, Trivy, OSV-Scanner, Grype).

In entrambe le fasi i risultati vengono unificati, abbinati alle CVE ufficiali (NVD), verificati da una seconda fonte, arricchiti con CISA KEV ed EPSS, ordinati per priorità (P1–P4) e raccolti in un **report PDF** e in una **versione TXT** leggibile da terminale con `cat`.

> 🐧 **Gira solo su Linux.** Da Windows (PowerShell, Git Bash, terminale di VS Code) il programma si ferma con un messaggio: lancia la Fase A da una macchina Linux che raggiunge il target (es. Kali in WSL2) e la Fase B dentro la VM Ubuntu da analizzare.

> ⚠️ **Usa lo strumento solo su sistemi di cui hai l'autorizzazione scritta.** La Fase A esegue scansioni attive: farle su sistemi altrui senza permesso è illegale.

---

## Indice

1. [Requisiti](#requisiti)
2. [Installazione](#installazione)
3. [Configurazione](#configurazione)
4. [Uso](#uso)
5. [Controllo dei prerequisiti](#controllo-dei-prerequisiti)
6. [Come funziona: i 7 blocchi](#come-funziona-i-7-blocchi)
7. [Il report](#il-report)
8. [Priorità e stati di verifica](#priorità-e-stati-di-verifica)
9. [Struttura del progetto](#struttura-del-progetto)
10. [Riepilogo dei comandi](#riepilogo-dei-comandi)
11. [Limiti noti](#limiti-noti)

---

## Requisiti

| Requisito | Fase | Obbligatorio | Note |
|---|---|---|---|
| Ubuntu Server 24.x | A, B | sì | la Fase B analizza questa macchina e assume apt/dpkg |
| Python ≥ 3.10 | A, B | sì | Ubuntu 24.04 ha Python 3.12 |
| `reportlab` | A, B | sì | genera il PDF |
| permessi sudo | A, B | sì | da lanciare con `sudo -E` |
| `nmap` + script `vulners` | A | sì | lo script `vulners` di solito è incluso in Nmap; senza, niente CVE da Nmap |
| OpenVAS / Greenbone (`gvmd`) + `python-gvm` | A | no | seconda fonte per la Fase A |
| `wpscan` + API token | A | no | usato solo se sul target c'è WordPress |
| `lynis` | B | sì | audit di hardening |
| `trivy` | B | sì | vulnerabilità dei pacchetti di sistema |
| `osv-scanner` | B | no | dipendenze applicative (pip, npm, …) |
| `grype` | B | no | seconda opinione sui pacchetti di sistema |
| accesso a Internet | A, B | consigliato | NVD, CISA KEV, EPSS e database di Trivy |

Il programma usa solo la libreria standard di Python, più `reportlab` (e `python-gvm` se usi OpenVAS).

---

## Installazione

Tutti i comandi vanno eseguiti **sulla macchina Linux** dove gira il programma: la VM Ubuntu per la Fase B, Ubuntu o Kali per la Fase A. Puoi installare ogni tool in due modi:

- **automatico:** `python3 main.py --controlla` trova cosa manca e lancia gli script di `sh_obbligatori/` e `sh_facoltativi/` (vedi [Controllo dei prerequisiti](#controllo-dei-prerequisiti));
- **manuale:** con i comandi qui sotto, che sono gli stessi contenuti negli script.

> **Non usare `sudo pip install`.** Su Ubuntu 24.04 `pip` fuori da un ambiente virtuale è bloccato (errore `externally-managed-environment`, PEP 668). Le librerie Python si installano con apt (`python3-reportlab`, `python3-gvm`). Non usare nemmeno `--break-system-packages` né `pipx` per le librerie.

### 0. Copiare il progetto e preparare la cartella

```bash
# entra nella cartella del progetto copiata sulla VM
cd Risk-Manager-Linux

# aggiorna l'elenco dei pacchetti
sudo apt update

# verifica cosa manca (non installa nulla)
python3 main.py --controlla
```

### 1. Obbligatori

**reportlab** (genera il PDF) – script `sh_obbligatori/install_reportlab.sh`

```bash
sudo apt update
# attiva il repository "universe" (su Ubuntu Server minimale può essere spento)
sudo apt install -y software-properties-common
sudo add-apt-repository -y universe
sudo apt update
# installa reportlab per il Python di sistema
sudo apt install -y python3-reportlab
# verifica
python3 -c "import reportlab; print('reportlab', reportlab.Version)"
```

**Nmap** (Fase A) – script `sh_obbligatori/install_nmap.sh`

```bash
sudo apt update
sudo apt install -y nmap
# verifica
nmap --version | head -n1
```

**Lynis** (Fase B) – script `sh_obbligatori/install_lynis.sh`

```bash
sudo apt update
sudo apt install -y lynis
# verifica
lynis show version
```

**Trivy** (Fase B) – script `sh_obbligatori/install_trivy.sh`

```bash
# strumenti per scaricare la chiave del repository
sudo apt-get install -y wget gnupg
# chiave GPG di Aqua Security
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
# repository di Trivy (lanciare UNA sola volta: ripetuto duplica la riga)
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee -a /etc/apt/sources.list.d/trivy.list
# installazione
sudo apt-get update
sudo apt-get install -y trivy
# verifica
trivy --version
```
Al primo avvio Trivy scarica il proprio database delle vulnerabilità: serve Internet e qualche minuto.

### 2. Facoltativi

**Grype** (Fase B) – script `sh_facoltativi/install_grype.sh`

```bash
sudo apt install -y curl
curl -sSfL https://get.anchore.io/grype | sudo sh -s -- -b /usr/local/bin
# verifica
grype version
```

**OSV-Scanner** (Fase B) – script `sh_facoltativi/install_osv_scanner.sh`

Lo script cerca da solo l'ultima release e ne verifica l'impronta SHA-256. A mano:

```bash
sudo apt install -y curl
# 1. apri https://github.com/google/osv-scanner/releases/latest e copia il link del file
#    osv-scanner_linux_amd64  (oppure osv-scanner_linux_arm64 su ARM)
curl -fL -o osv-scanner "LINK_COPIATO"
# 2. installa in /usr/local/bin
sudo install -m 755 osv-scanner /usr/local/bin/osv-scanner
rm osv-scanner
# verifica
osv-scanner --version
```

**python-gvm** (Fase A, per OpenVAS) – script `sh_facoltativi/install_python_gvm.sh`

```bash
sudo apt update
sudo apt install -y software-properties-common
sudo add-apt-repository -y universe
sudo apt update
sudo apt install -y python3-gvm
# verifica
python3 -c "import gvm; print('python-gvm', gvm.get_version())"
```
Installa solo la libreria: il server Greenbone/OpenVAS (`gvmd`) va installato a parte seguendo https://greenbone.github.io/docs/.

**Script Nmap `vulners`** (Fase A) – script `sh_facoltativi/install_nmap_vulners.sh`

Di solito è già incluso in Nmap. Per controllare e, se manca, installarlo:

```bash
# controlla se c'e'
ls /usr/share/nmap/scripts/vulners.nse
# se manca:
sudo apt install -y curl
curl -fsSL https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse -o vulners.nse
sudo install -m 644 vulners.nse /usr/share/nmap/scripts/vulners.nse
rm vulners.nse
sudo nmap --script-updatedb
```

**WPScan** (Fase A, solo per siti WordPress) – script `sh_facoltativi/install_wpscan.sh`

Su **Kali**:
```bash
sudo apt update
sudo apt install -y wpscan
```

Su **Ubuntu** serve Ruby ≥ 3.3. Ubuntu 24.04 ha Ruby 3.2, quindi la strada consigliata è lanciare la Fase A da Kali.
```bash
sudo apt install -y ruby-full ruby-dev build-essential libcurl4-openssl-dev zlib1g-dev
# controlla la versione di Ruby: deve essere 3.3 o superiore
ruby -v
# solo se la versione va bene:
sudo gem install wpscan
# verifica
wpscan --version
```

### 3. Verifica finale

```bash
python3 main.py --controlla
```
Se in fondo non compare il riquadro "DA SISTEMARE", tutti i requisiti obbligatori sono a posto.

### Alternativa: ambiente virtuale Python

Solo se apt non funziona per le librerie Python:

```bash
sudo apt install -y python3-venv
python3 -m venv --system-site-packages .venv
.venv/bin/pip install reportlab python-gvm
# da qui in poi lancia il programma con il Python del venv:
sudo -E .venv/bin/python main.py --controlla
```

---

## Configurazione

### Variabili d'ambiente (chiavi e credenziali)

Le chiavi non si scrivono mai nel codice: vengono lette dalle variabili d'ambiente.

| Variabile | Serve a | Se manca |
|---|---|---|
| `NVD_API_KEY` | interrogare NVD più velocemente | funziona, ma molto più lento (5 richieste ogni 30 s invece di 50) |
| `WPSCAN_API_TOKEN` | dati sulle vulnerabilità di WordPress | WPScan viene saltato |
| `GVM_USER`, `GVM_PASSWORD` | accesso a OpenVAS | OpenVAS viene saltato |
| `GVM_SOCKET` | socket di gvmd (default `/run/gvmd/gvmd.sock`) | si usa il default |
| `GVM_PORT_LIST_ID` | lista di porte di OpenVAS | si usa quella di default di gvmd |

```bash
export NVD_API_KEY="la-tua-chiave"
export GVM_USER="admin"
export GVM_PASSWORD="..."
```

> **Usa sempre `sudo -E`.** Un semplice `sudo` cancella le variabili d'ambiente e il programma non vede più le chiavi. `--controlla` ti avvisa se succede.

### `config.py`

Tutti i parametri modificabili stanno in `config.py`, nella radice del progetto. I principali:

| Parametro | Default | Significato |
|---|---|---|
| `RAM_MIN_DISPONIBILE_PCT` | 20 | sotto questa % di RAM libera il controllore sospende i job paralleli |
| `LOAD_MAX_PER_CORE` | 1.5 | carico per core oltre cui il controllore sospende i job |
| `MAX_WORKER` | 4 | massimo di job in parallelo |
| `CHECKBOX_MAX_ELEMENTI` | 3 | finding per gruppo (check-box) nel report |
| `TIMEOUT_SCANNER_S` | 3600 | tempo massimo per ogni scanner |
| `SKIP_DIRS` | `/proc`, `/sys`, … | cartelle escluse da Trivy e Grype |
| `PERCORSI_OSV` | `/opt`, `/srv`, `/var/www`, `/home` | dove OSV-Scanner cerca i lockfile |
| `NMAP_PORTE` | vuoto | porte di Nmap (vuoto = le 1000 più comuni) |
| `GVM_MIN_QOD` | 70 | qualità minima dei risultati di OpenVAS |
| `CVSS_*`, `EPSS_*` | 9.0 / 7.0 / 4.0, 0.5 / 0.1 | soglie della griglia di priorità |

---

## Uso

Lancia sempre il programma **dalla cartella principale del progetto**: i report e gli stati salvati finiscono in `./report/` della cartella da cui lo avvii.

```bash
# Fase A: scansione esterna di un host
sudo -E python3 main.py --fase A --target 203.0.113.10

# Fase B: analisi interna di questa macchina
sudo -E python3 main.py --fase B

# Entrambe in sequenza (prima A, poi B): due PDF separati
sudo -E python3 main.py --fase AB --target 203.0.113.10

# Riprendere dal blocco 4 usando lo stato salvato
sudo -E python3 main.py --fase B --da 4

# Rifare solo il report (blocco 7)
sudo -E python3 main.py --fase A --da 7

# Controllare i prerequisiti senza scansionare
python3 main.py --controlla
```

### Opzioni

| Opzione | Descrizione |
|---|---|
| `--fase A\|B\|AB` | fase da eseguire; `AB` le esegue entrambe, una dopo l'altra |
| `--target HOST` | host o IP da scansionare; obbligatorio per la Fase A dal blocco 1, ignorato dalla Fase B |
| `--da N` | blocco da cui partire (1–7); con N > 1 riprende lo stato salvato |
| `--a N` | ultimo blocco da eseguire (1–7) |
| `--controlla` | verifica i prerequisiti; si può combinare con `--fase` per controllare una sola fase |
| `--installa` | con `--controlla`: esegue senza chiedere gli script di `sh_obbligatori/` per i requisiti mancanti |
| `--installa-tutto` | con `--controlla`: come `--installa`, più gli script di `sh_facoltativi/` per i tool facoltativi |

### Comportamento

- Il controllo dei permessi sudo avviene **una volta sola, all'inizio**: con `--fase AB` non lo scopri dopo ore di Fase A.
- Con `--fase AB`, se la Fase A va in errore la Fase B parte comunque. Alla fine il programma elenca le fasi non completate e indica con quale `--da` riprenderle.
- Se interrompi con **Ctrl+C**, il programma ti dice qual è l'ultimo blocco completato e come riprendere.
- Al termine stampa il riepilogo dei finding per priorità e il percorso del PDF e del TXT.

### Codici di uscita

| Codice | Significato |
|---|---|
| 0 | tutto completato (oppure `--controlla` senza requisiti obbligatori mancanti) |
| 1 | almeno una fase non completata, sudo mancante, sistema non Linux, o requisiti obbligatori mancanti |
| 2 | argomenti non validi |
| 130 | interrotto con Ctrl+C |

---

## Controllo dei prerequisiti

```bash
python3 main.py --controlla            # entrambe le fasi
python3 main.py --controlla --fase B   # solo la Fase B
```

Non esegue nessuna scansione. Per ogni voce mostra:

- **OK** – presente;
- **MANCA** – requisito obbligatorio assente: la fase non può dare risultati utili;
- **avviso** – opzionale: la fase funziona, ma con meno fonti.

In fondo all'output i requisiti **MANCA** vengono ripetuti in un riquadro "DA SISTEMARE", con il comando o l'indicazione per risolverli, così non serve scorrere tutta la lista.

Controlla sistema operativo (Linux), versione di Python, distro, sudo, completezza di `config.py`, importabilità di tutti i moduli del progetto, `reportlab`, RAM e carico, i tool di ogni fase, le credenziali, la raggiungibilità di NVD, CISA KEV ed EPSS, e gli stati salvati (con l'ultimo blocco completato).

Esce con codice 1 se manca qualcosa di obbligatorio, quindi si può usare negli script come controllo prima della scansione:

```bash
python3 main.py --controlla --fase B && sudo -E python3 main.py --fase B
```

### Installazione automatica dei requisiti mancanti

Gli script di installazione stanno in due cartelle:

- `sh_obbligatori/` – requisiti **obbligatori** (voci MANCA);
- `sh_facoltativi/` – tool **facoltativi** (voci "avviso"): aggiungono fonti, ma la fase funziona anche senza.

Se una voce è mancante e c'è lo script corrispondente, `--controlla` lo indica: le voci MANCA nel riquadro "DA SISTEMARE", i facoltativi in un elenco sotto. Poi può eseguirli al posto tuo:

```bash
python3 main.py --controlla                   # chiede conferma: prima per gli obbligatori, poi per i facoltativi
python3 main.py --controlla --installa        # esegue senza chiedere solo gli obbligatori
python3 main.py --controlla --installa-tutto  # esegue senza chiedere obbligatori e facoltativi
```

Dopo l'installazione il controllo viene ripetuto, così vedi subito cosa è stato risolto. Se uno script fallisce, gli altri vengono eseguiti comunque e alla fine viene indicato quale ha dato errore. Gli script usano `sudo` da soli se servono e richiedono Internet. Se il programma non gira in un terminale interattivo (es. lanciato da uno script) e mancano `--installa` / `--installa-tutto`, mostra solo i comandi da usare.

Gli script si possono anche eseguire a mano, uno per uno:

```bash
bash sh_obbligatori/install_trivy.sh
bash sh_facoltativi/install_grype.sh
```

**Obbligatori – `sh_obbligatori/`**

| Voce | Script | Come installa |
|---|---|---|
| `reportlab (PDF)` | `install_reportlab.sh` | apt `python3-reportlab` (attiva universe se serve) |
| `trivy` | `install_trivy.sh` | repository apt ufficiale di Aqua Security |
| `nmap` | `install_nmap.sh` | apt `nmap` |
| `lynis` | `install_lynis.sh` | apt `lynis` |
| `dpkg-query` | `install_dpkg.sh` | *(nessuno script: su Ubuntu è sempre presente)* |

**Facoltativi – `sh_facoltativi/`**

| Voce | Fase | Script | Come installa |
|---|---|---|---|
| `grype` | B | `install_grype.sh` | installer ufficiale di Anchore in `/usr/local/bin` |
| `osv-scanner` | B | `install_osv_scanner.sh` | ultima release ufficiale da GitHub in `/usr/local/bin`, con verifica SHA-256 se pubblicata |
| `python-gvm (OpenVAS)` | A | `install_python_gvm.sh` | apt `python3-gvm` (attiva universe se serve) |
| `script nmap vulners` | A | `install_nmap_vulners.sh` | solo se manca: scarica `vulners.nse` e aggiorna il database di Nmap |
| `wpscan` | A | `install_wpscan.sh` | apt su Kali; su Ubuntu `gem install`, che richiede Ruby ≥ 3.3 |

Note:

- **WPScan su Ubuntu 24.04:** Ubuntu 24.04 ha Ruby 3.2, mentre WPScan ne richiede almeno la 3.3. In quel caso lo script si ferma con un messaggio. La strada più semplice è lanciare la Fase A da Kali, dove basta `sudo apt install wpscan`.
- **OpenVAS / Greenbone:** `install_python_gvm.sh` installa solo la libreria Python, non il server Greenbone (`gvmd`), che va installato a parte seguendo https://greenbone.github.io/docs/.
- **Aggiungere uno script:** basta creare `install_<nome>.sh` nella cartella giusta. I nomi che `main.py` cerca sono quelli nelle tabelle qui sopra.
- **A-capo:** gli script vanno salvati con a-capo Unix (LF). Con gli a-capo di Windows (CRLF) bash va in errore.

---

## Come funziona: i 7 blocchi

Le due fasi seguono gli stessi 7 blocchi numerati. Dopo ogni blocco lo stato viene salvato in `./report/stato_fase_A.pkl` o `./report/stato_fase_B.pkl`, così puoi rieseguire un blocco qualsiasi con `--da`.

| # | Blocco | Fase A | Fase B |
|---|---|---|---|
| 1 | Scansione | Nmap e OpenVAS in parallelo, poi WPScan se trova WordPress | Lynis, Trivy, OSV-Scanner e Grype in parallelo |
| 2 | Aggregazione | unisce i duplicati (stesso host + stessa CVE) | unisce i duplicati (stesso pacchetto, versione e CVE) |
| 3 | Match CVE | confronta gli ID con NVD e scarta quelli inesistenti | idem |
| 4 | Verifica | conta le fonti che concordano | conta le fonti e controlla dpkg e il changelog del pacchetto |
| 5 | KEV + EPSS | segna le CVE sfruttate attivamente e la probabilità di sfruttamento | idem |
| 6 | Spiegazione e priorità | testo in italiano, rimedio, livello P1–P4 | idem |
| 7 | Report | validazione, gruppi da 3 (check-box), PDF e TXT | idem |

I job paralleli (scanner e verifiche) passano dal **controllore**, che prima di avviarne uno nuovo controlla RAM libera e carico della CPU. Se la macchina è sotto sforzo il job aspetta; dopo `ATTESA_MAX_S` secondi senza via libera viene saltato e segnato nel report.

Se una fonte esterna (NVD, KEV, EPSS) non risponde, la fase prosegue e il report lo segnala nella sezione "Note e limiti".

---

## Il report

Il PDF viene salvato in `./report/report_fase_<A|B>_<AAAAMMGG_HHMMSS>.pdf`. È in A4 orizzontale, con una sezione per pagina.

Accanto al PDF viene creato un file `.txt` con lo stesso nome e lo stesso contenuto, in testo semplice (110 colonne), da leggere direttamente sul server:

```bash
cat report/report_fase_B_20261015_133000.txt
less report/report_fase_B_20261015_133000.txt   # per scorrere con le frecce, q per uscire
```

**Fase A**

1. Riepilogo: target, numero di finding per priorità, esito di ogni scanner
2. Superficie esposta: porte aperte, servizi e versioni (da Nmap)
3. Griglia di priorità di intervento
4. Dettaglio dei finding P1–P3, a gruppi da 3
5. Note e limiti

**Fase B**

1. Riepilogo: sistema, numero di finding per priorità, esito di ogni scanner, hardening index di Lynis
2. Griglia di priorità di intervento
3. Dettaglio dei finding P1–P3, a gruppi da 3
4. Hardening (warning e suggerimenti di Lynis)
5. Note e limiti

I finding P4 compaiono solo nella griglia, per tenere il dettaglio leggibile.

---

## Priorità e stati di verifica

### Livelli di priorità

Per ogni CVE si calcola un livello; il finding prende il peggiore tra le sue CVE.

| Livello | Quando |
|---|---|
| **P1 – Immediata** | CVE nel catalogo CISA KEV (sfruttata attivamente), oppure EPSS ≥ 50%, oppure CVSS ≥ 9.0 con EPSS ≥ 10% |
| **P2 – Alta** | CVSS ≥ 7.0, oppure EPSS ≥ 10% |
| **P3 – Media** | CVSS ≥ 4.0, oppure punteggi non disponibili (per non sottostimare) |
| **P4 – Bassa** | tutto il resto |

Casi particolari:

- **finding senza CVE** (es. Lynis): la priorità viene dalla severità del tool (critical → P2, high → P3, il resto → P4);
- **CVE esclusa dalla verifica** (patch già applicata dalla distro): P4.

### Stati di verifica

| Stato | Significato |
|---|---|
| `confermata` | almeno due fonti indipendenti concordano |
| `da_verificare` | una sola fonte, o verifica non completata: controlla a mano |
| `non_confermata` | la CVE risulta già corretta nel changelog Ubuntu (backport della patch) |

---

## Struttura del progetto

```
risk_assessment/
├── main.py                  punto di ingresso (CLI)
├── VERSION                  numero di versione (1.0.0)
├── CHANGELOG.md             storia delle versioni
├── sh_obbligatori/          script install_<nome>.sh per i requisiti obbligatori
├── sh_facoltativi/          script install_<nome>.sh per i tool facoltativi
├── config.py                parametri e lettura delle variabili d'ambiente
├── core/                    componenti condivisi
│   ├── paths.py             pwd, cartella ./report, nomi dei file con timestamp
│   ├── runner.py            sottoprocessi senza shell, timeout, controllo sudo
│   ├── modelli.py           Finding, CVEInfo, Priorita, ContestoFase, stati
│   ├── sistema.py           sistema target fisso: Ubuntu Server 24.x
│   ├── controllore.py       RAM/CPU → ok/stop, esecuzione parallela controllata
│   ├── aggregatore.py       unione dei duplicati e somma delle fonti
│   ├── checkbox.py          gruppi da 3 finding verso il report
│   └── validatore.py        validazione e normalizzazione finale
├── cve/                     pipeline CVE condivisa dalle due fasi
│   ├── nvd_client.py        client NVD API 2.0 con cache e limiti di richiesta
│   ├── match.py             finding → CVE ufficiali
│   ├── verifica.py          seconda verifica indipendente
│   ├── kev_epss.py          CISA KEV + EPSS
│   ├── spiegazione.py       spiegazione in italiano e rimedio
│   └── priorita.py          griglia di priorità P1–P4
├── fase_a_esterna/
│   ├── fase_a.py            orchestratore dei 7 blocchi
│   ├── report_a.py          sezioni del report della Fase A
│   └── scanner/             nmap_scan.py, openvas_scan.py, wpscan_scan.py
├── fase_b_interna/
│   ├── fase_b.py            orchestratore dei 7 blocchi
│   ├── report_b.py          sezioni del report della Fase B
│   └── scanner/             lynis_scan.py, trivy_scan.py, osv_scan.py, grype_scan.py
└── reporting/
    └── pdf_builder.py       builder PDF multipagina condiviso

report/                      creata a runtime nella cartella di lancio (PDF e stati salvati)
```

Le singole fasi si possono lanciare anche direttamente come moduli, sempre dalla radice del progetto:

```bash
sudo -E python3 -m fase_a_esterna.fase_a --target 203.0.113.10
sudo -E python3 -m fase_b_interna.fase_b --da 4
```

---

## Riepilogo dei comandi

Tutti i comandi si lanciano dalla cartella principale del progetto, su Linux.

**Controllo e installazione dei requisiti**

```bash
python3 main.py --controlla                        # verifica tutto (Fase A e B), chiede se installare
python3 main.py --controlla --fase A               # verifica solo la Fase A
python3 main.py --controlla --fase B               # verifica solo la Fase B
python3 main.py --controlla --installa             # installa senza chiedere i requisiti obbligatori
python3 main.py --controlla --installa-tutto       # installa senza chiedere obbligatori e facoltativi
```

**Script di installazione singoli**

```bash
bash sh_obbligatori/install_reportlab.sh
bash sh_obbligatori/install_nmap.sh
bash sh_obbligatori/install_lynis.sh
bash sh_obbligatori/install_trivy.sh
bash sh_facoltativi/install_grype.sh
bash sh_facoltativi/install_osv_scanner.sh
bash sh_facoltativi/install_python_gvm.sh
bash sh_facoltativi/install_nmap_vulners.sh
bash sh_facoltativi/install_wpscan.sh
```

**Variabili d'ambiente** (prima di lanciare le fasi)

```bash
export NVD_API_KEY="la-tua-chiave"
export WPSCAN_API_TOKEN="il-tuo-token"
export GVM_USER="admin"
export GVM_PASSWORD="la-tua-password"
export GVM_SOCKET="/run/gvmd/gvmd.sock"     # solo se diverso dal default
```

**Esecuzione delle fasi**

```bash
sudo -E python3 main.py --fase A --target 192.168.1.26     # Fase A: scansione esterna
sudo -E python3 main.py --fase B                           # Fase B: analisi interna
sudo -E python3 main.py --fase AB --target 192.168.1.26    # entrambe, due report separati
```

**Ripresa e singoli blocchi**

```bash
sudo -E python3 main.py --fase B --da 4          # riprende dal blocco 4
sudo -E python3 main.py --fase A --da 3 --a 5    # esegue solo i blocchi da 3 a 5
sudo -E python3 main.py --fase A --da 7          # rigenera solo il report
```

**Lettura dei report**

```bash
ls report/                                       # elenco di report e stati salvati
cat report/report_fase_B_*.txt                   # legge il report TXT
less report/report_fase_B_*.txt                  # lo scorre con le frecce (q per uscire)
```

**Lancio delle fasi come moduli** (alternativa a `main.py`)

```bash
sudo -E python3 -m fase_a_esterna.fase_a --target 192.168.1.26
sudo -E python3 -m fase_b_interna.fase_b --da 4
```

**Aiuto**

```bash
python3 main.py --help
```

---

## Limiti noti

- **Solo Ubuntu Server 24.x.** Su un'altra distro il programma registra un avviso nel log, ma la verifica locale (dpkg, changelog) e i comandi di rimedio (apt) assumono Ubuntu.
- **Falsi positivi di Nmap.** Le CVE di Nmap derivano dal banner e dalla versione del servizio. Su Ubuntu le patch vengono spesso portate su versioni vecchie (backport), quindi la versione "sembra" vulnerabile anche quando non lo è. Per questo serve la Fase B, che controlla il changelog del pacchetto.
- **Fonti non del tutto indipendenti.** Trivy e Grype usano banche dati in parte sovrapposte: due segnalazioni non equivalgono a due conferme indipendenti al 100%.
- **OSV-Scanner** sull'host copre le dipendenze applicative nei percorsi configurati, non i pacchetti di sistema (quelli li coprono Trivy e Grype).
- **Nomi dei pacchetti.** La verifica locale funziona solo se il nome del pacchetto nel finding coincide con quello di apt; altrimenti il finding resta `da_verificare`.
- **Descrizioni NVD in inglese.** La descrizione ufficiale della CVE non viene tradotta; il resto della spiegazione è in italiano.
- **NVD senza API key** è lento: con molte CVE il blocco 3 può richiedere parecchi minuti.
- **Stati salvati.** I file `.pkl` in `./report/` sono scritti dal programma stesso: non caricare stati provenienti da fonti non fidate.
# Risk-Manager-Linux
