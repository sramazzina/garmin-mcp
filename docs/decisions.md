# Decisioni e verifiche

## Fase 0: verifica (30/12/2026)

### Esito

Un server minimo `MODERN` con un tool fittizio funziona con Claude Code 2.1.358. Il client ha negoziato la revisione MCP 2026-07-28, ha letto l'elenco dei tool e ha eseguito il tool.

### Versioni

| Componente | Versione | Nota |
|---|---|---|
| Java | 21 LTS | provato con Temurin 21.0.10 |
| Spring Boot | 4.2.1 | ultima stabile al 29/12/2026 |
| Spring AI | 2.1.1 | compilato con Boot 4.2.1; porta MCP Java SDK 2.2.1 |
| Spring Security | 7.2.1 | gestita da Boot, dalla Fase 1 |
| Keycloak | 26.8.4 | `cimd` e `resource-indicators` ancora sperimentali |
| PostgreSQL | 18.7 | esiste la 19; resta la 18, come da specifica |
| Flyway | 12.11.0 | versione gestita da Boot, Apache 2.0 |
| Testcontainers | 2.0.5 | MIT; nessun rilascio dal 20/04/2026, da tenere d'occhio |
| WireMock | 3.13.3 | Apache 2.0; la 4 è in beta |
| ArchUnit | 1.5.1 | Apache 2.0 |

Le versioni usate solo dalle fasi successive sono state controllate sulle fonti, non provate.

### D1. Protocollo `MODERN`

- **Decisione:** si usa `MODERN`. Sono supportati solo i client che parlano la revisione MCP 2026-07-28; per Claude Code, dalla versione 2.1.323 con le impostazioni MCP predefinite (`MCP_SDK_GENERATION=v1` e `MCP_PROTOCOL_NEGOTIATION=legacy` forzano la revisione precedente).
- **Motivo:** l'utente usa sempre versioni aggiornate di Claude.
- **Conseguenza:** i client che usano `initialize` non possono collegarsi. Il supporto completo di claude.ai non è confermato: va verificato prima di impostare `ENABLE_ANTHROPIC_CLOUD=true`.

### D2. Server di prova senza protezioni

Nella Fase 0 mancano token, filtro IP e audit. Il server ascolta solo su `127.0.0.1` e non contiene dati Garmin né segreti. Le protezioni arrivano nelle Fasi 1 e 2, prima di qualunque dato reale.

### D3. Porta locale 18090

Le porte 8080 e 8090 sono già occupate sulla macchina di sviluppo.

### D4. Il server dichiara solo i tool

Per default Spring AI dichiara anche `completions`, `prompts`, `resources` e le notifiche di modifica. Con le notifiche attive Claude Code apre un canale permanente `subscriptions/listen`. L'elenco dei tool è fisso, quindi queste funzioni sono disattivate.

### D5. Health check su una porta interna separata

INV-2 e INV-3 valgono senza eccezioni per la porta applicativa. L'health check di Docker usa una seconda porta, interna e mai pubblicata, che espone solo `health` senza dettagli e non dà accesso a `/mcp`, ai tool o ai dati. Decisione dell'utente del 30/12/2026, da realizzare e provare nella Fase 1.

### Comportamento osservato

| Richiesta | Risposta |
|---|---|
| `server/discover` | `200`, `supportedVersions: ["2026-07-28"]` |
| `tools/list` | `200`, un solo tool con `readOnlyHint=true` e `destructiveHint=false` |
| `tools/call` | `200`, testo atteso |
| `initialize` di un client vecchio | `400`, codice `-32020`, `Missing required header: Mcp-Method`, nessuna sessione |
| metodo sconosciuto | `404`, codice `-32601` |
| header `Origin` estraneo | `403` |
| `GET /mcp` | `405` |

### Esito dei punti [verificare]

- **Garmin:** autenticazione e tutti i 16 endpoint della sezione 9 coincidono con lo Swagger e con il client Python ufficiale. L'API non è stata chiamata.
- **Intervalli massimi (Swagger ufficiale):** 28 giorni per passi e stress; 31 per sonno, idratazione e Body Battery; 1 anno per i riepiloghi giornalieri. Per HRV, VO2 max, peso e ricerca attività non è dichiarato alcun limite.
- **IP dei connettori Anthropic:** `160.79.104.0/21` e `153.61.216.0/21` confermati.
- **Claude Code:** comandi della sezione 12 e redirect `http://localhost:8765/callback` confermati sulla documentazione, non ancora provati.
- **claude.ai:** URL di callback confermato.

### Differenze dalla specifica

1. **Sezione 4:** `MODERN` al posto di `STATELESS`. Specifica già aggiornata.
2. **Sezione 5, metadati OAuth:** i valori predefiniti di Spring Security non producono `resource` e `resource_metadata` corretti per `/mcp`, e il `401` non contiene `scope`. Servono configurazione e un piccolo `AuthenticationEntryPoint` nella Fase 1.
3. **Sezione 10, corpo massimo di 1 MB:** per default il server accetta 16 MB. Nella Fase 1 basta impostare `spring.ai.mcp.server.modern.max-request-size=1MB`: provato, un corpo di 2 MB riceve `413`.
4. **Sezione 9:** proposta di un limite nostro di 31 giorni dove Garmin non ne dichiara uno.
5. **Sezione 12:** senza browser locale, `claude mcp login` accetta anche l'URL di ritorno incollato a mano; il tunnel SSH è facoltativo.

### Questioni aperte

- Fase 1: aggiungere i test automatici per `Origin` estraneo, metodo sconosciuto e `GET /mcp`, finora provati solo a mano; aggiungere il checksum della distribuzione al Maven wrapper.
- Leggere i "Supplemental Terms for Personal API Access" di Garmin prima della Fase 3: si accettano quando si crea la chiave e il loro testo non è stato trovato.
- Confermare il limite di 31 giorni prima della Fase 4.

## Fase 1: accesso (30/12/2026)

### Esito

Il server ha il filtro IP, il resource server OAuth2 e un Keycloak locale con MFA obbligatoria.

- **Criterio di uscita:** la matrice di accesso automatica è tutta verde. `./mvnw verify` esegue 176 test unitari e HTTP e 17 test di integrazione con un Keycloak reale.
- **Verifica della guida (`docs/dev-setup.md`):** eseguita con una configurazione usa e getta. Claude Code 2.1.358, con una configurazione temporanea, ha completato il login con TOTP e risulta collegato. MCP Inspector 2.21.0 ha completato il login e ha letto l'elenco dei tool.
- **Da fare:** il login manuale dell'utente, con Claude Code e la sua passkey, non è ancora stato fatto.
- **Non provato:**
  - una chiamata a un tool dall'interno di Claude Code;
  - l'inoltro delle porte con SSH;
  - l'override `KC_PUBLIC_PORT`;
  - `down` senza `-v` e riavvio;
  - l'importazione del client claude.ai in questo stack (la importa il test di integrazione, su un Keycloak di prova);
  - `claude mcp login` con il browser aperto in automatico o con una passkey;
  - una passkey reale (solo un authenticator virtuale).

Health interno (D5): realizzato e provato sulla porta 18091, solo loopback.

### D6. Accettati solo access token `at+jwt` firmati RS256

- **Decisione:** il server accetta solo token con header `typ` uguale a `at+jwt`, algoritmo RS256, `iss` e `aud` esatti, `exp` obbligatorio e `sub` in `app.security.allowed-subjects`.
- **Motivo:** un ID token o un altro JWT dello stesso realm non deve aprire `/mcp`.
- **Conseguenza:** ogni client Keycloak deve avere l'attributo `access.token.header.type.rfc9068`. Senza, Keycloak emette `typ` `JWT` e ogni richiesta riceve `401`.

### D7. Risposta `401` generica

Il `401` non dice quale controllo è fallito: non contiene `error_description`. Contiene l'indirizzo dei metadati e lo scope richiesto.

### D8. `jwk-set-uri` solo `https`

- **Decisione:** `http` è ammesso solo verso il loopback o verso il nome di un container (senza punti).
- **Motivo:** le chiavi decidono quali token sono creduti. Con `http` verso un host remoto, chi controlla la rete può sostituirle.
- **Conseguenza:** dentro la rete Docker interna le chiavi viaggiano in chiaro.

### D9. Keycloak irraggiungibile

Se Keycloak non risponde e le chiavi non sono in cache, una richiesta con token riceve `500`. Nessun tool viene eseguito.

### D10. Scadenza delle regole dell'allowlist

- `expires` è una data intera: la regola vale fino alla fine di quel giorno, ora di `Europe/Rome`.
- Una regola senza `expires` non scade mai (sezione 6: la data è facoltativa). Una scadenza dimenticata non viene segnalata.
- Il file va sostituito in modo atomico (file nuovo, poi `mv`): un file scritto a metà può essere valido per un ciclo di ricarica.

### D11. Durata delle sessioni

Access token 5 minuti. Sessione del browser: 30 minuti di inattività, 10 ore al massimo. Sessioni offline: 30 giorni. Così un browser lasciato aperto non salta l'MFA per un mese. La password ha almeno 14 caratteri.

### D12. La passkey è un secondo fattore, registrato al primo login

- **Decisione:** il login è password più secondo fattore. Chi non ne ha uno deve registrare una passkey con verifica dell'utente. TOTP e codici di recupero sono alternative.
- **Conseguenza:** fino al primo login, chi conosce la password può registrare il fattore. Il primo login va fatto subito. Lo stesso vale se si cancellano tutti i secondi fattori.

### D13. Amministratore permanente con MFA

L'amministratore di bootstrap del realm `master` ha solo la password e può reimpostare le credenziali del realm `garmin-mcp`: aggira l'MFA. La guida lo sostituisce con un amministratore permanente con MFA, disattiva il password grant di `admin-cli` e attiva la protezione brute force nel realm `master` (modalità `Lockout temporarily`, che per default è `Disabled`). Nella Fase 5 la console di amministrazione non deve essere raggiungibile dal nome pubblico.

### D14. Impostazioni vietate nella configurazione esterna

Il file esterno non deve impostare `server.address`, `server.tomcat.remoteip.*`, `server.forward-headers-strategy` o `management.server.*`: esporrebbero il server o la porta di health, o indebolirebbero il filtro IP. L'applicazione non lo controlla. In sviluppo `app.ip-filter.trusted-proxies` resta non impostata: con `127.0.0.1` un client locale potrebbe falsificare `X-Forwarded-For`.

### D15. Tomcat non registra il testo delle richieste che rifiuta

- **Decisione:** nell'`application.properties` del progetto i logger `org.apache.coyote.http11.Http11Processor` e `org.apache.tomcat.util.http.parser.Cookie` sono a livello `warn`.
- **Motivo:** Tomcat analizza la richiesta prima di ogni filtro. A livello `INFO` scrive il testo che non riesce a leggere (riga di richiesta, header `Authorization`, `Host`, cookie), quindi anche un token, pure da un IP non ammesso (INV-6). Vale anche per la porta di health.
- **Conseguenza:** gli errori di lettura delle richieste non compaiono più nei log. La configurazione esterna non deve abbassare questi due livelli. HTTP/2 non è abilitato: se lo si abilita, vanno ricontrollati anche i suoi logger.

### Risposte di Tomcat prima del filtro IP

Tomcat risponde da solo ad alcune richieste prima del filtro IP, anche da un IP non ammesso: `OPTIONS *` riceve `200` con l'header `Allow`, le richieste malformate ricevono `400`. Non viene eseguito codice dell'applicazione. Nella Fase 5 le coprono firewall e proxy.

### Trappole del realm

- `--import-realm` salta un realm esistente: le modifiche al file non arrivano a un database già creato.
- `GARMIN_MCP_RESOURCE_URL` viene letta solo all'importazione. Se è sbagliata, ogni token riceve `401`.
- Dichiarare `clientScopes` nel file toglie tutti gli scope predefiniti: `basic` (che porta `sub`), `roles` e i client `account` e `account-console` con i loro ruoli devono restare nel file.
- `admin-cli` è disattivato nel realm: per default darebbe token con la sola password. Il flusso `garmin-deny` rifiuta comunque ogni password grant.
- `garmin:read` è uno scope predefinito del client perché porta il mapper dell'audience.
- Il client `account` ha lo standard flow disattivato: accettava un login senza PKCE.
- Un POST di registrazione passkey senza i campi del modulo produce un `500` di Keycloak. Non crea una sessione.
- Il container di Keycloak gira con UID 1000: i file segreti con permessi `600` devono appartenere a quell'UID.
- `garmin-claude-ai.partial.json` si importa a mano, solo con `ENABLE_ANTHROPIC_CLOUD=true`.

### Comportamento osservato

- Claude Code 2.1.358 chiede `scope=garmin:read offline_access`, con `prompt=consent` e il parametro `resource` (visti nell'indirizzo di autorizzazione stampato da `claude mcp login --no-browser`). Non è comparsa una pagina di consenso. Il test manuale deve confermarlo.
- Con un login PKCE eseguito da uno script, non da Claude Code, la richiesta di `offline_access` ha prodotto un refresh token di tipo `Offline`.
- MCP Inspector 2.21.0 usa di default il protocollo vecchio e riceve `400`. Serve `--protocol-era modern`.

### Questioni aperte

- Login manuale dell'utente con Claude Code (criterio per il via alla Fase 2).
- Una raffica di token con `kid` sconosciuto può provocare richieste ripetute delle chiavi a Keycloak. Rate limit nella Fase 5.
- `--hostname-admin` di Keycloak non limita l'accesso: il proxy deve bloccare i percorsi di amministrazione (`/admin`, `/realms/master`).

### Rimandato alla Fase 5

- Script che genera le regole di firewall e proxy dall'allowlist.
- Allowlist dei percorsi di Keycloak nel proxy. Percorsi usati da login e OAuth, osservati in locale:
  - `/realms/garmin-mcp/protocol/openid-connect/auth`
  - `/realms/garmin-mcp/protocol/openid-connect/token`
  - `/realms/garmin-mcp/protocol/openid-connect/certs`
  - `/realms/garmin-mcp/login-actions/*`
  - `/resources/*`
  - metadati: `/realms/garmin-mcp/.well-known/openid-configuration` e `/.well-known/oauth-authorization-server/realms/garmin-mcp`
  - solo per la console dell'account: `/realms/garmin-mcp/account/*`, `.../protocol/openid-connect/login-status-iframe.html*` e `.../protocol/openid-connect/3p-cookies/*`
  - logout e revoca dei token: non osservati, da verificare.
- Rate limit.
- Hardening dei container.
- Health check Docker dell'applicazione con `GET`: `HEAD` riceve `403`.
