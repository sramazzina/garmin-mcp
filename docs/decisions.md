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
