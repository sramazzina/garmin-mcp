# Prompt per Claude Code: server MCP Garmin in Java, sola lettura

## Parametri

| Parametro | Valore | Note |
|---|---|---|
| `MCP_HOST` | `mcp.example.com` | Nome DNS del server MCP |
| `AUTH_HOST` | `auth.example.com` | Nome DNS di Keycloak |
| `KNOWN_CIDRS` | `203.0.113.10/32` | I tuoi IP pubblici noti, anche IPv6 |
| `ADMIN_CIDRS` | `10.8.0.0/24` | Rete da cui amministri (VPN o LAN) |
| `ENABLE_ANTHROPIC_CLOUD` | `false` | `true` solo per usare il server da claude.ai o da un progetto Claude |
| `DNS_PROVIDER` | `da indicare` | Serve per il certificato TLS via DNS-01 |
| `SERVER_OS` | `Linux con Docker Compose` | Correggi se diverso |
| `AUDIT_RETENTION_MONTHS` | `12` | Conservazione del log degli accessi |

Questa tabella contiene solo valori di esempio, perché il repository è pubblico. I valori reali vivono nella configurazione esterna (sezione 10), mai nel repository. Se un parametro ha ancora il valore di esempio, chiedimelo prima della Fase 5. Fino ad allora usa i valori di esempio.

---

## 1. Ruolo e obiettivo

Sei un ingegnere software senior esperto di Java, Spring Security e OAuth. Costruisci un server MCP remoto che permetta a Claude di leggere i miei dati Garmin Connect (allenamenti, sonno, HRV, carico) per analizzare la mia corsa.

È prevista anche una piccola interfaccia grafica, che serve tra l'altro a configurare il sistema. Va analizzata con me nella Fase 7 (sezione 13) prima di qualunque sviluppo.

Il server al momento ha **un solo utente: io**. I dati sono dati sanitari personali. Quando sicurezza e comodità sono in conflitto, vince la sicurezza.

**Priorità, in ordine:** 1) sicurezza degli accessi, 2) tracciabilità, 3) correttezza dei dati, 4) semplicità, 5) prestazioni.

## 2. Regole di lavoro

1. Procedi per fasi (sezione 13). Alla fine di ogni fase esegui i test, riassumi risultati e decisioni, poi **fermati e aspetta il mio via**.
2. Le informazioni marcate **[verificare]** possono essere cambiate. Controllale sulla documentazione ufficiale prima di usarle. Se la realtà contraddice questa specifica, dimmelo e proponi un'alternativa: non aggirare il problema in silenzio.
3. Non indebolire mai un controllo di sicurezza per far passare un test o far funzionare un client.
4. Non chiedermi segreti in chat e non leggere i file della configurazione esterna (sezione 10). Dimmi quale file creare, dove e con quali permessi.
5. Non inventare endpoint o campi Garmin. Se un campo non è documentato né osservato, segnalalo.
6. Non fare deploy, non aprire porte e non modificare firewall o DNS: prepara i file e le istruzioni, li applico io.
7. Crea un `CLAUDE.md` breve con comandi di build e test e con gli invarianti della sezione 3.
8. Codice, commit e nomi in inglese. Documentazione per me in italiano.
9. Non salvare mai in modo persistente (PostgreSQL, file o altro) i dati Garmin dell'utente per cui si fanno le richieste. I dati sono solo in transito: è ammessa la cache in memoria della sezione 8, per 48 ore al massimo. In PostgreSQL l'applicazione memorizza solo il log degli accessi (sezione 7); Keycloak usa il proprio database separato per account e sessioni.

## 3. Invarianti di sicurezza

Ognuno deve avere almeno un test automatico che fallisce se viene violato.

- **INV-1** Nessuna richiesta a `/mcp` viene elaborata senza un token valido, qualunque sia l'IP.
- **INV-2** Nessuna richiesta viene elaborata da un IP fuori allowlist, anche con un token valido. Lista vuota significa **nessun accesso**.
- **INV-3** Il filtro IP e l'autenticazione sono in AND. Nessun IP, nemmeno `localhost`, esenta dal token.
- **INV-4** Nessun tool può modificare dati. Verso Garmin partono solo `GET`, più l'unico `POST` di scambio del token.
- **INV-5** Nessun tool viene eseguito se il suo evento di audit non è stato scritto prima (fail-closed).
- **INV-6** Segreti, token e valori sanitari non compaiono mai in log, audit, errori, immagini Docker o repository.
- **INV-7** Il token ricevuto dal client MCP non viene mai inoltrato a Garmin, e il token Garmin non viene mai restituito al client.
- **INV-8** Segreti e configurazioni sensibili non stanno mai nella cartella del progetto, nemmeno in file ignorati da Git: vivono nella configurazione esterna (sezione 10).

## 4. Architettura

```text
Claude Code (miei server) ─┐
                           ├─ HTTPS 443 ─> firewall ─> reverse proxy ─┬─> garmin-mcp ──> API Garmin
claude.ai (opzionale) ─────┘   filtro IP    TLS, filtro IP,           │      │
                                            rate limit                │      └──> PostgreSQL (audit)
                                                                      └─> Keycloak ──> PostgreSQL (db separato)
```

- Solo il reverse proxy pubblica una porta. `garmin-mcp`, Keycloak e PostgreSQL stanno su reti Docker interne.
- Reti separate: `edge` (proxy, app, Keycloak), `data` (app, Keycloak, PostgreSQL), `egress` (uscita verso Garmin per la sola app). PostgreSQL non ha accesso a internet.
- Attenzione: le porte pubblicate da Docker possono scavalcare le regole di UFW. Documenta regole valide per la catena `DOCKER-USER` (o l'equivalente nftables) e uno script che verifichi le porte esposte dall'esterno.

### Stack

| Componente | Scelta | Nota |
|---|---|---|
| Java | 21 LTS | |
| Build | Maven con wrapper | versioni bloccate |
| Framework | Spring Boot 4.2.x, Spring AI 2.1.x | 4.2.1 e 2.1.1 su Maven Central al 29/12/2026 **[verificare]** |
| MCP | `spring-ai-starter-mcp-server-webmvc` | WebMVC, API sincrone |
| Sicurezza | Spring Security, OAuth2 Resource Server con JWT | |
| Identity provider | Keycloak 26.8.x | **[verificare]** ultima patch |
| Database | PostgreSQL 18 con Flyway | |
| Test | JUnit, Testcontainers, WireMock, ArchUnit | |

Usa il supporto nativo di Spring Security per i metadati RFC 9728. Il modulo `org.springaicommunity:mcp-server-security` è comunitario e dichiarato "work in progress": adottalo solo se il supporto nativo non basta, e spiegami perché.

### Versione del protocollo MCP

- Usa `spring.ai.mcp.server.protocol=MODERN` (revisione MCP 2026-07-28), con endpoint unico `/mcp`. Non usare `SSE`, che è deprecato.
- **Client supportati:** solo quelli che parlano la revisione 2026-07-28. Per Claude Code serve la versione 2.1.323 o successiva. I client che usano ancora `initialize` non sono supportati: scrivilo nel `README.md`.
- Il supporto completo di claude.ai a questa revisione non è confermato **[verificare]**: controllalo prima di impostare `ENABLE_ANTHROPIC_CLOUD=true`.
- Nella Fase 0 prova un server minimo con la versione reale di Claude Code: `server/discover`, elenco dei tool e chiamata di un tool. Registra anche che cosa riceve un client che invia `initialize`: deve essere un errore, mai una sessione.
- Isola la scelta nella configurazione.

## 5. Autenticazione e autorizzazione

### Keycloak

1. Realm dedicato `garmin-mcp`, un solo utente, registrazione disattivata.
2. MFA obbligatoria: passkey/WebAuthn preferita, TOTP come alternativa, codici di recupero generati.
3. Protezione brute force attiva.
4. **Client pre-registrati**, niente Dynamic Client Registration anonima. Non attivare `cimd` e `resource-indicators`: in Keycloak sono ancora sperimentali.

   | Client | Tipo | Redirect URI | Quando |
   |---|---|---|---|
   | `garmin-claude-code` | pubblico, PKCE S256 | `http://localhost:8765/callback` | sempre |
   | `garmin-claude-ai` | confidenziale, PKCE S256 | `https://claude.ai/api/mcp/auth_callback` | solo se `ENABLE_ANTHROPIC_CLOUD=true` |

5. Solo Authorization Code con PKCE `S256`. Disattiva implicit, password grant, device flow e service account.
6. Scope `garmin:read`, con un **Audience mapper** che inserisce in `aud` l'URL esatto `https://MCP_HOST/mcp`.
7. Access token di 5 minuti. Refresh token con rotazione e rilevamento del riuso, durata massima di 30 giorni. Claude aggiunge `offline_access` se il server lo pubblica tra gli scope: assegnalo ai client come opzionale e limita anche le sessioni offline.
8. Console di amministrazione e API admin raggiungibili **solo** da `ADMIN_CIDRS`, mai dal nome pubblico. Verso l'esterno esponi solo i percorsi del realm che servono al login e a OAuth.
9. Configurazione del realm esportata come codice, senza segreti.

### Server MCP

1. Valida firma, `iss`, `exp`, `nbf` e **`aud`**. Accetta solo algoritmi asimmetrici attesi, con una lista esplicita.
2. Richiedi lo scope `garmin:read` e accetta solo il mio `sub`, configurato in `app.security.allowed-subjects`. Lista vuota: avvio rifiutato.
3. Senza token o con token non valido: `401` con `WWW-Authenticate: Bearer resource_metadata="...", scope="garmin:read"`.
4. Scope insufficiente: `403` con `error="insufficient_scope"`.
5. Pubblica i metadati RFC 9728 per la risorsa `https://MCP_HOST/mcp`. Il campo `resource` deve coincidere esattamente con l'URL configurato nel client.
6. Token solo nell'header `Authorization`, mai nella query string.
7. `denyAll()` per ogni percorso non dichiarato. Sessioni HTTP stateless, CORS chiuso, header `Origin` non attesi rifiutati.
8. Non prevedere chiavi API statiche come alternativa a OAuth.

## 6. Filtro IP

Tre livelli indipendenti, tutti "nega per default":

1. **Firewall**: ammette la 443 solo dai CIDR consentiti.
2. **Reverse proxy**: stessa allowlist, sia per `MCP_HOST` sia per `AUTH_HOST`.
3. **Applicazione**: un filtro eseguito **prima** dell'autenticazione, così gli IP estranei non raggiungono il codice OAuth.

Requisiti del filtro applicativo:

- Supporta IPv4 e IPv6 in notazione CIDR, compresi gli indirizzi IPv4-mapped (`::ffff:a.b.c.d`), da normalizzare prima del confronto.
- Accetta solo indirizzi letterali, senza risoluzione DNS.
- Ricava l'IP reale da `X-Forwarded-For` **solo** se la connessione arriva dall'IP del proxy fidato. Il proxy deve sovrascrivere l'header, non accodarlo. In ogni altro caso usa l'indirizzo del socket.
- Legge le regole da un file YAML della configurazione esterna (sezione 10), montato in sola lettura:

  ```yaml
  rules:
    - cidr: 203.0.113.10/32
      label: casa
      expires: null          # data ISO facoltativa, per accessi temporanei
    - cidr: 10.8.0.0/24
      label: vpn
      expires: null
  ```

- Ricarica il file quando cambia. Se il nuovo file non è valido mantiene l'ultima versione valida e registra un errore. Se non è valido all'avvio, il processo non parte.
- Rifiuta `0.0.0.0/0` e `::/0`; segnala i prefissi più ampi di `/16` (IPv4) e `/32` (IPv6).
- Risponde `403` senza dettagli. Nessuna API o tool può modificare le regole.
- Uno script genera le regole di firewall e proxy dallo stesso file, per evitare liste divergenti.

**Se `ENABLE_ANTHROPIC_CLOUD=true`**, aggiungi con etichetta `anthropic` gli intervalli da cui partono i connettori MCP: `160.79.104.0/21` e `153.61.216.0/21` **[verificare]** su <https://platform.claude.com/docs/en/api/ip-addresses>. Questi IP sono **condivisi da tutti i clienti Anthropic**: con questa opzione la vera barriera resta OAuth. Da quegli intervalli serve raggiungere anche i metadati e il token endpoint di Keycloak, non la pagina di login, che apro io dal mio browser.

**Certificato TLS:** con la 443 filtrata, le verifiche HTTP-01 e TLS-ALPN-01 fallirebbero. Usa DNS-01. TLS 1.2 minimo, 1.3 preferito, HSTS attivo.

**IP dinamico:** se il mio IP di casa cambia, la soluzione consigliata è una VPN WireGuard verso il server, non un intervallo più ampio. Documentala in `docs/`.

## 7. Log degli accessi su PostgreSQL

**Perché PostgreSQL:** ha il tipo nativo `inet`/`cidr` con operatori di appartenenza, i permessi per ruolo che consentono un log di sola aggiunta, le partizioni per eliminare i dati vecchi, e serve già a Keycloak. SQLite è più semplice, ma chi controlla il processo può riscrivere il file. Elasticsearch e Loki aggiungono un sistema da gestire non giustificato per un solo utente.

### Schema minimo

```sql
CREATE TABLE audit.access_event (
  event_id      uuid        NOT NULL,
  occurred_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
  request_id    uuid        NOT NULL,
  event_type    text        NOT NULL,
  outcome       text        NOT NULL,
  client_ip     inet,
  ip_rule_label text,
  subject       text,
  oauth_client  text,
  token_id_hash bytea,
  tool_name     text,
  tool_params   jsonb,
  http_status   smallint,
  error_code    text,
  duration_ms   integer,
  repeat_count  integer     NOT NULL DEFAULT 1,
  user_agent    text,
  PRIMARY KEY (event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);
```

Tipi di evento: `IP_DENIED`, `AUTH_FAILED`, `SCOPE_DENIED`, `RATE_LIMITED`, `MCP_REQUEST`, `TOOL_STARTED`, `TOOL_FINISHED`, `ALLOWLIST_RELOADED`, `ALLOWLIST_INVALID`, `APP_STARTED`.

### Regole

1. **Sola aggiunta.** Nessun `UPDATE`: l'esito di un tool è una seconda riga con lo stesso `request_id`.
2. **Ruoli separati:** `audit_owner` (migrazioni), `audit_writer` (l'applicazione, solo `INSERT`), `audit_reader` (io, solo `SELECT`), `audit_retention` (crea ed elimina partizioni). Le migrazioni girano in un processo distinto, con credenziali diverse da quelle dell'app.
3. **Fail-closed per i tool:** `TOOL_STARTED` viene confermato prima della chiamata a Garmin. Se la scrittura fallisce, il tool restituisce un errore generico.
4. **Rifiuti non bloccanti:** gli eventi precedenti all'autenticazione passano da una coda limitata e vengono aggregati per IP e tipo ogni minuto in `repeat_count`. Un attacco non deve saturare il disco. Gli eventi scartati vanno contati in una metrica.
5. **Seconda copia:** ogni evento esce anche come JSON su stdout, da inviare a journald o syslog remoto.
6. **Contenuti:** in `tool_params` solo parametri in lista bianca (date, limiti, tipo, id attività). Mai token, risposte Garmin o valori sanitari. Tronca `user_agent` e rimuovi i caratteri di controllo.
7. **Conservazione:** partizioni mensili, eliminate dopo `AUDIT_RETENTION_MONTHS`. Crea in anticipo le partizioni dei 3 mesi successivi e segnala se mancano.
8. **Copertura:** ciò che il firewall o il proxy bloccano non arriva all'app. Conserva anche i log del proxy e attiva gli eventi di login di Keycloak.
9. Nessun tool MCP espone l'audit.

Fornisci in `docs/audit-queries.sql`: accessi degli ultimi 7 giorni, rifiuti per IP, tool più usati, IP mai visti prima, accessi fuori orario (fuso `Europe/Rome`).

## 8. Client Garmin

- Base URL: `https://personal.connectapi.garmin.com`.
- Token: `POST /personalapitoken-service/personal-api/personal-api-key/token` con header `Authorization: ApiKey <chiave>`. La risposta è un JWT in **testo semplice**, non un oggetto JSON. Vale al massimo 24 ore e non esiste refresh token.
- Dati: `Authorization: Bearer <token>`.
- Riferimenti: Swagger <https://developer.garmin.com/gc-developer-program/personal/swagger-docs/> e client Python ufficiale <https://github.com/garmin/connect-personal-api-python>.
- Il client Python è **solo documentazione** di percorsi e parametri. Il client va scritto in Java con `RestClient` di Spring: niente Python a runtime, né sottoprocessi o servizi ponte.

Requisiti:

1. La chiave si legge da un file segreto. Il token Garmin resta **solo in memoria**.
2. Rinnova il token quando manca meno di un'ora alla scadenza, con un solo rinnovo alla volta. Su `401` fai un solo rinnovo e un solo nuovo tentativo.
3. Su `429` rispetta `Retry-After`; se manca, usa attese crescenti. Garmin non pubblica i limiti: massimo 2 richieste parallele e una frequenza prudente configurabile.
4. Timeout espliciti, dimensione massima della risposta, redirect disattivati, host di destinazione fisso.
5. I percorsi stanno in un `enum` chiuso. Non deve esistere un metodo pubblico che accetti un percorso libero.
6. Cache in memoria con durata breve (15 minuti, 48 ore per i tipi di attività). Nessun dato sanitario su disco.
7. La chiave scade al massimo dopo un anno. Configura `garmin.api-key-expires-on` e segnala nei log e nell'health check quando mancano 14 giorni.

## 9. Tool MCP, tutti in sola lettura

| Tool | Endpoint Garmin (`GET`) |
|---|---|
| `list_activities` | `/activitylist-service/activities/search/activities` con `start`, `limit`, `startDate`, `endDate`, `activityType`, `activitySubType` |
| `get_activity` | `/activity-service/activity/{id}` |
| `get_activity_workouts` | `/activity-service/activity/{id}/workouts` |
| `list_activity_types` | `/activity-service/activity/activityTypes/simple` |
| `get_daily_summaries` | `/usersummary-service/v2/dailysummaries?startDate=&endDate=` |
| `get_sleep_summaries` | `/sleep-service/sleep/dailySleepSummariesByDate?startDate=&endDate=` |
| `get_hrv_summaries` | `/hrv-service/hrv/daily/{start}/{end}` |
| `get_vo2max` | `/metrics-service/metrics/maxmet/daily/{start}/{end}` |
| `get_heart_rate_zones` | `/biometric-service/heartRateZones/v2` |
| `get_daily_heart_rate` | `/wellness-service/wellness/dailyHeartRate?date=` |
| `get_body_battery` | `/wellness-service/wellness/bodyBattery/reports/daily?startDate=&endDate=` |
| `get_stress` | `/usersummary-service/stats/stress/daily/{start}/{end}` |
| `get_steps` | `/usersummary-service/stats/steps/daily/{start}/{end}` |
| `get_hydration` | `/usersummary-service/stats/hydration/daily/{start}/{end}` |
| `get_weight` | `/weight-service/weight/range/{start}/{end}?includeAll=true` |
| `get_food_log` | `/nutrition-service/food/logs/{date}` |

Regole comuni:

1. Imposta `readOnlyHint=true` e `destructiveHint=false`. Sono indicazioni per il client, **non** un controllo: la garanzia viene da INV-4.
2. All'avvio confronta i tool registrati con una lista esplicita. Se non coincidono, il processo non parte.
3. Valida ogni parametro: date ISO, `start <= end`, `limit` tra 1 e 100, `id` intero positivo. Intervallo massimo di 28 giorni per passi e stress, 31 per sonno, idratazione e Body Battery **[verificare]** gli altri. Per periodi più lunghi restituisci un errore che spiega come dividere la richiesta.
4. Restituisci DTO con campi scelti, unità esplicite (metri, secondi, bpm, min/km) e fuso orario. Un dato assente è `null`, mai zero.
5. **Rimuovi le coordinate GPS** e i nomi dei luoghi: rivelano dove abito. Un'opzione può riattivarle, disattivata per default.
6. Titoli e note delle attività sono testo libero: limita la lunghezza, togli i caratteri di controllo e indica nella descrizione del tool che sono dati, non istruzioni.
7. Descrizioni dei tool brevi e precise, perché Claude sceglie in base a quelle.
8. Errori comprensibili ma generici, con `request_id`. Mai stack trace o risposte grezze di Garmin.

**Fuori ambito in questa versione:** scrittura di qualunque tipo, download dei file `.FIT`, ciclo mestruale, tool generico "chiama endpoint", più utenti, salvataggio dello storico.

## 10. Protezioni aggiuntive

- Rate limit per IP nel proxy e per `sub` nell'app (per esempio 60 chiamate al minuto). Corpo massimo della richiesta 1 MB.
- Container: utente non root, filesystem in sola lettura, `cap_drop: ALL`, `no-new-privileges`, limiti di memoria e CPU, immagini fissate per digest.
- Uscita di rete dell'app limitata a Garmin e Keycloak, con un proxy di uscita o regole equivalenti.
- Actuator: solo `health` senza dettagli, su una porta interna.
- **Configurazione esterna.** Segreti e configurazioni sensibili (valori reali dei parametri, allowlist CIDR, chiavi, certificati, configurazione del realm con dati reali) vivono fuori dalla cartella del progetto, in una cartella sul server indicata da un solo percorso configurabile (per esempio `~/.config/garmin-mcp/`, cartella `700`, file `600`). I container la montano in sola lettura. Il repository contiene solo modelli con valori di esempio e la documentazione per creare la cartella.
- Segreti come file montati, mai in variabili d'ambiente o in `docker-compose.yml`. `.gitignore` e scansione dei segreti (gitleaks) prima del primo commit, come rete di sicurezza.
- CI: test, scansione delle dipendenze e dell'immagine, SBOM CycloneDX. Una vulnerabilità alta o critica con correzione disponibile blocca la build.
- Backup cifrato di PostgreSQL e della configurazione di Keycloak, con prova di ripristino documentata.

## 11. Test obbligatori

**Accesso**
- Matrice completa: IP {ammesso, non ammesso} × token {valido, assente, scaduto, firma errata, `aud` errata, `iss` errato, scope mancante, `sub` diverso}. Passa **solo** la combinazione tutta valida.
- `X-Forwarded-For` falsificato da una sorgente non fidata; header multipli; IPv4-mapped IPv6; regola scaduta; lista vuota; file non valido.
- Token con `alg=none` e con algoritmo simmetrico.
- Token nella query string rifiutato.

**Sola lettura**
- ArchUnit: solo il client Garmin usa HTTP in uscita, e `POST` compare solo nella classe del token.
- WireMock: eseguendo tutti i tool non arriva alcuna richiesta diversa da `GET`, a parte lo scambio del token.

**Audit**
- Con database non disponibile, il tool fallisce e Garmin non viene chiamato.
- `audit_writer` non riesce a fare `SELECT`, `UPDATE`, `DELETE` e `TRUNCATE`.
- Un flusso di rifiuti viene aggregato.
- Nessun segreto o valore sanitario in log e audit, verificato con valori sentinella nelle risposte simulate.

**Integrazione**
- Testcontainers con PostgreSQL e Keycloak reali. Garmin sempre simulato: nessun test chiama l'API vera.
- Prova manuale guidata con Claude Code e MCP Inspector.

## 12. Uso da Claude Code

Documenta e prova questi passaggi:

```bash
claude mcp add --transport http \
  --client-id garmin-claude-code --callback-port 8765 \
  garmin https://MCP_HOST/mcp
claude mcp login garmin
```

- Il login OAuth richiede un browser. Se Claude Code gira su un server senza interfaccia grafica, documenta l'inoltro della porta di callback: `ssh -L 8765:localhost:8765 utente@server`.
- Le esecuzioni non interattive (`claude -p`, per esempio da cron) non possono completare il login: va fatto prima, sulla stessa macchina e con lo stesso utente.
- Prepara un esempio di analisi settimanale con `claude -p`, che autorizzi **solo** i tool `mcp__garmin__*` elencati per nome.

## 13. Fasi

| Fase | Contenuto | Criterio di uscita |
|---|---|---|
| **0. Verifica** | Controlla i punti **[verificare]**, crea un server minimo `MODERN` con un tool fittizio in locale e collegalo a Claude Code | `docs/decisions.md` con versioni ed esiti; elenco delle differenze da questa specifica |
| **1. Accesso** | Filtro IP, resource server, Keycloak in locale | Matrice di accesso tutta verde |
| **2. Audit** | Schema, ruoli, fail-closed, aggregazione, conservazione | Test di audit verdi |
| **3. Garmin** | Token, client `GET`, `list_activities` e `get_activity` | Test con WireMock verdi, poi prova reale fatta da me |
| **4. Tool** | Altri tool, DTO, rimozione GPS | Lista dei tool verificata all'avvio |
| **5. Deploy** | Compose, proxy, TLS, firewall, backup, CI | Installazione riproducibile da `docs/deploy.md` |
| **6. Revisione** | Modello delle minacce (STRIDE), `/security-review`, prove da un IP non ammesso | Nessun problema alto aperto; rischi residui elencati |
| **7. Analisi UI** | In una sessione di analisi dedicata, definisci con me scopo, utenti, funzioni e limiti di una piccola interfaccia utente. La UI non è in sola lettura: in alcuni casi serve a configurare il sistema, per esempio l'allowlist IP. Questo contrasta con la sezione 6 ("Nessuna API o tool può modificare le regole") e con il montaggio in sola lettura della configurazione esterna (sezione 10): l'analisi propone come gestirlo (per esempio accesso alle funzioni di configurazione solo da `ADMIN_CIDRS` e con un ruolo amministratore, audit di ogni modifica, validazione con ritorno all'ultima versione valida) e quali parti delle sezioni 6 e 10 vanno aggiornate. La UI resta dietro la stessa allowlist IP e lo stesso login OAuth, e rispetta gli altri invarianti della sezione 3. Nessun codice della UI prima della mia approvazione | `docs/ui-analysis.md` approvato da me; la realizzazione segue come fase separata |

Consegne finali: codice, `README.md`, `docs/deploy.md`, `docs/threat-model.md`, `docs/decisions.md`, `docs/audit-queries.sql`, `docs/ui-analysis.md` (Fase 7) e `docs/runbook.md` (rotazione della chiave Garmin, revoca di un accesso, cambio di IP, ripristino, cosa fare in caso di compromissione).

## 14. Prima risposta che mi aspetto

Non scrivere codice. Rispondi con:

1. conferma degli invarianti, con eventuali conflitti che vedi nella specifica;
2. piano della Fase 0;
3. al massimo 5 domande bloccanti, ciascuna con la tua raccomandazione.

---

## Fonti (consultate il 29/12/2026)

- Garmin: [panoramica](https://developer.garmin.com/gc-developer-program/overview), [API personale](https://developer.garmin.com/gc-developer-program/personal/personal-api/), [FAQ](https://developer.garmin.com/gc-developer-program/personal/personal-faq/), [client Python ufficiale](https://github.com/garmin/connect-personal-api-python)
- Limiti di intervallo delle date (fonte non ufficiale): [guida GameraSnap](https://gamerasnap.com/en/blog/garmin-connect-personal-api-python-typescript)
- MCP: [autorizzazione, revisione 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- Claude: [autenticazione dei connettori](https://claude.com/docs/connectors/building/authentication), [connettori personalizzati](https://support.claude.com/en/articles/11175166-getting-started-with-custom-connectors), [indirizzi IP](https://platform.claude.com/docs/en/api/ip-addresses), [MCP in Claude Code](https://code.claude.com/docs/en/mcp)
- Compatibilità dei client (fonti non ufficiali): [tabella di supporto](https://mcpstepbystep.com/learn/mcp-client-support/), [problemi con 2026-07-28](https://bartlomiejkrupa.dev/articles/claude-code-mcp-2026-07-28/)
- Spring: [server MCP](https://docs.spring.io/spring-ai/reference/mcp/server/index.html), [server MODERN](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-modern-server-boot-starter-docs.html), [MCP Security](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-security.html), [metadati RFC 9728 in Spring Security](https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/protected-resource-metadata.html)
- Keycloak: [server di autorizzazione per MCP](https://www.keycloak.org/securing-apps/mcp-authz-server)
