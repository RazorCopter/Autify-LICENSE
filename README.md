# Autify-LICENSE

Server licenze centralizzato per le installazioni Autify on-premise.

Il repository espone un solo container FastAPI con database SQLite persistente. Le installazioni cliente comunicano con questo servizio tramite HTTPS; i payload applicativi sono inoltre cifrati con AES-256-GCM usando `LICENSE_SHARED_SECRET`.

## Architettura

```text
Autify cliente (autify-api) -- HTTPS --> licenze.ghome.it
                                            |
                                    autify-license-server
                                            |
                                      volume SQLite
```

## Configurazione

1. Copiare `.env.example` in `.env`.
2. Generare due segreti distinti:

   ```bash
   openssl rand -hex 32
   openssl rand -hex 32
   ```

3. Assegnare il primo a `LICENSE_SHARED_SECRET` e il secondo a `LICENSE_ADMIN_KEY`.
4. Configurare lo stesso `LICENSE_SHARED_SECRET` negli stack Autify cliente.

La chiave amministrativa resta sul server. La dashboard la usa per ottenere un cookie di sessione HttpOnly. Per separare la rotazione amministrativa dalla cifratura dei codici, impostare `LICENSE_CODE_STORAGE_KEY`. Se il database contiene gi? codici cifrati con la vecchia chiave amministrativa, impostare come chiave di archiviazione il precedente valore amministrativo **prima** di ruotare la chiave di accesso.

Le sessioni amministrative durano 8 ore per impostazione predefinita. La durata puo' essere configurata con `LICENSE_ADMIN_SESSION_HOURS` (da 1 a 168 ore). `LICENSE_ADMIN_COOKIE_SECURE` deve restare `true` quando il servizio e' pubblicato in HTTPS; puo' essere impostato a `false` esclusivamente durante test locali in HTTP.

## Avvio

```bash
docker compose up --build -d
docker compose ps
curl http://127.0.0.1:8001/health
```

Il bind predefinito e' `127.0.0.1:8001`: pubblicare il servizio con nginx, Traefik o un altro reverse proxy dotato di certificato TLS valido per `licenze.ghome.it`. Se il reverse proxy gira in un altro container, impostare un indirizzo o una rete Docker compatibile con quella configurazione.

## Dashboard amministrativa

La dashboard e' disponibile sullo stesso servizio:

```text
https://licenze.ghome.it/admin/
```

Consente di:

- consultare i contatori (cliccabili come filtri), cercare per azienda, suffisso o istanza, ordinare e sfogliare l'elenco;
- generare licenze da 1, 6 o 12 mesi oppure a vita, con moduli abilitati e numero massimo di utenti facoltativi;
- copiare tutti i codici, il testo email o un CSV; esportare l'elenco in CSV;
- aprire la scheda di una licenza per mostrare il codice, estendere la scadenza, rilasciare, revocare, annullare la revoca o eliminare, con la cronologia degli eventi;
- vedere le scadenze dei prossimi 12 mesi e i clienti attivi che non si collegano da oltre 14 giorni;
- gestire l'anagrafica clienti;
- controllare il radar anomalie e il registro eventi;
- scaricare un backup del database.

I nuovi codici completi sono conservati cifrati con AES-256-GCM e sono recuperabili esclusivamente da un amministratore autenticato. L'hash continua a essere usato per la validazione. Le licenze create prima della versione 1.2.0 conservano soltanto hash e suffisso, quindi il loro codice completo non e' recuperabile. Gli elenchi e i dettagli API non espongono mai il codice: indicano soltanto `code_available`, mentre il recupero avviene tramite un endpoint amministrativo dedicato.

L'eliminazione e' permanente. La dashboard chiede di scrivere il nome dell'azienda; per una licenza attiva l'API richiede anche `force=true`.

Il rilascio libera l'installazione ma **non** annulla una revoca: per quella c'e' un'azione dedicata. Una licenza rilasciata compare come "Rilasciata" e la scadenza continua a decorrere.

Le sessioni della dashboard sono conservate in memoria. Un riavvio del container disconnette gli amministratori senza influire sulle licenze. E' comunque raccomandato proteggere `/admin/` con Cloudflare Access, VPN o un controllo equivalente a livello di reverse proxy.

Gli endpoint amministrativi continuano ad accettare l'header `X-License-Admin-Key` per automazioni e integrazioni server-to-server.

## Portainer Git stack

- Repository: `https://github.com/RazorCopter/Autify-LICENSE.git`
- Reference: `refs/heads/main`
- Compose path: `docker-compose.yml`
- Variabili obbligatorie: `LICENSE_SHARED_SECRET`, `LICENSE_ADMIN_KEY`
- Se Portainer deve raggiungere la porta pubblicata dall'host, impostare `LICENSE_BIND_ADDRESS=0.0.0.0` e limitarne l'accesso tramite firewall/reverse proxy.

## API operative

- `GET /health`: health check pubblico.
- `POST /v1/admin/licenses`: crea una licenza, richiede header `X-License-Admin-Key`.
- Le rotte `/v1/admin/licenses/{ref}` accettano l'ID univoco della licenza oppure il suffisso di 6 caratteri, se non ambiguo.
- `POST /v1/admin/licenses/{ref}/unrevoke`, `/extend` (`{"months": 12}`) e `PUT /entitlements` (`{"features": [], "max_users": null}`).
- `GET /v1/admin/events`, `/anomalies`, `/customers`, `/backup`; `PUT /v1/admin/customers`.
- `GET /v1/admin/licenses/{code_suffix}/code`: recupera il codice completo cifrato a riposo, se disponibile.
- `DELETE /v1/admin/licenses/{code_suffix}`: elimina definitivamente una licenza; richiede `force=true` se attiva.
- `POST /v1/admin/licenses/revoke`: revoca una licenza, richiede lo stesso header.
- `POST /v1/activate`: attivazione cifrata da parte di un'istanza Autify.
- `POST /v1/deactivate`: permette a un'installazione on-premise di rilasciare autonomamente la propria licenza. Il codice torna disponibile per un?altra installazione con la scadenza originale. Una licenza revocata non pu? essere disattivata dal cliente.
- `POST /v1/validate`: validazione cifrata da parte di un'istanza Autify.

Consultare il codice e i test in `license_server/tests` per i payload amministrativi aggiornati.

## Test

```bash
python -m pip install -r license_server/requirements.txt -r license_server/requirements-test.txt
cd license_server
python -m pytest tests -q
```

## Backup

Il database si trova nel volume Docker `autify_license_data` al percorso `/data/licenses.db`. Il server crea una copia consistente al giorno in `/data/backups` e conserva le ultime `LICENSE_BACKUP_KEEP` (14). Il pulsante "Scarica backup" ne crea una aggiornata. Le copie nello stesso volume non proteggono dalla perdita del volume: portarle anche altrove. Conservare a parte `LICENSE_CODE_STORAGE_KEY`, senza la quale i codici salvati non sono leggibili.

## Chiave di archiviazione dei codici

Impostare `LICENSE_CODE_STORAGE_KEY` prima di ruotare la chiave amministrativa. Se i codici esistenti sono cifrati con un'altra chiave, ricifrarli:

```bash
docker compose exec -e LICENSE_OLD_CODE_STORAGE_KEY=<vecchia> -e LICENSE_CODE_STORAGE_KEY=<nuova> autify-license-server python -m app.rekey
```

Poi impostare la nuova chiave in `.env` e riavviare. Se finora la variabile era vuota, la vecchia chiave e' `LICENSE_ADMIN_KEY`.

## Indirizzo reale dei client

I limiti di accesso, attivazione e validazione si applicano per indirizzo IP. Dietro un reverse proxy impostare `FORWARDED_ALLOW_IPS` con l'IP da cui il proxy raggiunge il container, altrimenti tutti i client risultano uno solo. Non usare `*` se la porta e' raggiungibile senza passare dal proxy.

## Avvisi di scadenza

Configurare `LICENSE_ALERT_WEBHOOK_URL` (POST JSON) e/o le variabili SMTP (STARTTLS). Un controllo orario invia un avviso per ogni soglia di `LICENSE_ALERT_DAYS`.

## Moduli, limiti e versione client

Se una licenza ha moduli o un numero massimo di utenti, le risposte di attivazione e validazione includono `features` e `max_users`; altrimenti il formato e' invariato. L'applicazione cliente deve leggerli per farli rispettare. Se la richiesta contiene `app_version`, il server la mostra nella scheda della licenza.

## Credenziali per installazione

Il server supporta (dalla 1.2.1) client aggiornati con credenziali individuali e risposte firmate. Configurare `LICENSE_INSTALLATION_KEYS` come oggetto JSON con nome uguale a `instance_id` e un segreto casuale distinto per valore. Impostare `LICENSE_RESPONSE_SIGNING_KEY` con un seed Ed25519 di 32 byte in esadecimale e distribuire ai client la sola chiave pubblica. Configurare `LICENSE_ALLOW_SHARED_SECRET=false` dopo la migrazione di tutti i client per rifiutare il formato precedente.

Il formato aggiornato aggiunge `key_id` all?envelope. La chiave AES ? SHA-256 del segreto UTF-8. Il dato autenticato aggiuntivo AES-GCM ? il JSON compatto ASCII di `[direction, operation, key_id]`, con direzione `request` o `response` e operazione `activate`, `validate` o `deactivate`. La risposta ha una `signature` Ed25519 in Base64 URL-safe sul JSON compatto ASCII di `[operation, key_id, nonce, ciphertext]`. Il client verifica la firma e confronta il `request_nonce` decifrato con quello della richiesta in corso.

## Reverse proxy

Proteggere sia `/admin/` sia `/v1/admin/` con il controllo di accesso del proxy e lasciare ai client le rotte operative. Impostare `LICENSE_ALLOWED_HOSTS` con i nomi autorizzati, inclusi quelli degli health check. Applicare HTTPS e un limite di 16 KiB al corpo HTTP al proxy. Il server applica lo stesso limite prima del parsing.
