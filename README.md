# Domain Scanner (3-letter domains)

Scanner desktop in Python con GUI moderna per cercare domini di 3 lettere disponibili su:
- `.it`
- `.com`
- `.net`
- `.org`
- `.io`
- `.ai`

## Funzioni principali
- Scansione veloce asincrona (RDAP)
- Profili di scansione: `fast`, `balanced`, `accurate`
- Stati: `available`, `registered`, `uncertain`, `error`
- Re-check dedicato dei soli risultati `uncertain`
- Fallback WHOIS per `.it` e `.io`
- Storico scansioni su SQLite
- Filtri live e ricerca risultati
- Export CSV della scansione selezionata
- Export HTML con dashboard KPI (overview, TLD breakdown, errori, latency)

## Requisiti
- Python 3.11+

## Installazione
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Avvio
```powershell
python -m src.domain_scanner.app
```

## Note importanti
- Senza API registrar, l'affidabilità dipende dagli endpoint RDAP pubblici.
- `uncertain` indica rate-limit, timeout o risposta non conclusiva.
- Per 17.576 combinazioni x 6 TLD = 105.456 controlli, il tempo dipende da rete e limiti server.
