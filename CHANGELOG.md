# Changelog – Risk-Manager-Linux

La v1 (questa cartella: `Risk-Manager-Linux`) non riceve più **novità**: le nuove funzioni vanno
nella cartella `Risk-Manager-Linux-v2`. Riceve invece le **correzioni** di bug e di sicurezza, che fanno salire solo l'ultimo numero di versione (1.0.1, 1.0.2, ...).

## 1.0.0 – 15/10/2026

Prima versione, completa.

- `main.py --fase A|B|AB`: Fase A (esterna: Nmap, OpenVAS, WPScan) e Fase B (interna: Lynis, Trivy,
  OSV-Scanner, Grype), 7 blocchi ripetibili con `--da` / `--a`.
- Pipeline CVE: match con NVD, verifica indipendente (dpkg + changelog Ubuntu), CISA KEV, EPSS,
  spiegazione in italiano, priorità P1–P4.
- Report PDF e TXT in `./report/`.
- `--controlla` con riquadro "DA SISTEMARE" e installazione automatica (`--installa`,
  `--installa-tutto`) tramite gli script di `sh_obbligatori/` e `sh_facoltativi/`.
- Sistema target fisso: Ubuntu Server 24.x.

## Versioni successive (cartella `Risk-Manager-Linux-v2`)

- 2.0.0 – target autorizzati, menu `--gestisci-target`, uscita `--json`, riepilogo JSON.
- 2.1.0 – lati separati: `esterna.py` (Fase A) e `interna.py` (Fase B).
