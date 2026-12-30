# Ambiente di sviluppo locale e prova manuale (Fase 1)

Questa guida porta da un repository appena clonato al login di Claude Code sul server MCP, tutto su `localhost`. **Vale solo per lo sviluppo:** Keycloak usa HTTP in chiaro. Non usarla su un server esposto.

Esegui tutti i comandi dalla cartella del repository, salvo dove indicato.

```mermaid
sequenceDiagram
    participant C as Claude Code
    participant M as garmin-mcp (18090)
    participant B as Browser
    participant K as Keycloak (18080)
    C->>M: richiesta senza token
    M-->>C: 401 con l'indirizzo dei metadati
    C->>B: apre la pagina di login (PKCE, scope garmin:read offline_access)
    B->>K: password e secondo fattore
    K-->>B: redirect a localhost:8765 con un codice
    B-->>C: codice
    C->>K: scambia il codice con i token
    C->>M: richiesta con l'access token (5 minuti)
    M-->>C: risultato del tool
```

## 1. Prerequisiti

- Java 21.
- Docker con Docker Compose.
- `openssl`.
- Node.js, solo per MCP Inspector (provato con la versione 26).
- Claude Code 2.1.323 o successivo (provato con 2.1.358).
- Un browser con una passkey che verifica l'utente (PIN o biometria): chiave di sicurezza, telefono o gestore di password.
- Le porte 18080, 18090, 18091 e 8765 libere.

Controlla il tuo ID utente:

```bash
id -u
```

Deve rispondere `1000`. Il container di Keycloak gira con UID 1000 e deve poter leggere i file segreti con permessi `600`. Con un altro UID, fermati: Keycloak non parte.

### Se la macchina non ha un browser

Apri il browser sul tuo computer e inoltra le porte con SSH, dal tuo computer:

```bash
ssh -L 18080:localhost:18080 -L 8765:localhost:8765 utente@server
```

Negli indirizzi usa sempre `localhost`, mai `127.0.0.1`: le passkey richiedono `localhost`.

## 2. Crea la configurazione esterna

I segreti e i valori reali stanno fuori dal repository.

1. Imposta le variabili. **Ripeti questo passo in ogni nuovo terminale.**

   ```bash
   export GARMIN_MCP_CONFIG_DIR="$HOME/.config/garmin-mcp"
   export GARMIN_MCP_RESOURCE_URL="http://localhost:18090/mcp"
   ```

2. Controlla che la cartella non esista già. Il comando deve rispondere che non esiste. Se esiste, non proseguire: il passo 4 sovrascriverebbe i tuoi file.

   ```bash
   ls -d "$GARMIN_MCP_CONFIG_DIR"
   ```

3. Crea le cartelle:

   ```bash
   install -d -m 700 "$GARMIN_MCP_CONFIG_DIR" "$GARMIN_MCP_CONFIG_DIR/secrets"
   ```

4. Copia i modelli:

   ```bash
   install -m 600 deploy/config-template/application.properties "$GARMIN_MCP_CONFIG_DIR/application.properties"
   install -m 600 deploy/config-template/ip-allowlist.yml "$GARMIN_MCP_CONFIG_DIR/ip-allowlist.yml"
   install -m 600 deploy/config-template/secrets/keycloak.conf.example "$GARMIN_MCP_CONFIG_DIR/secrets/keycloak.conf"
   install -m 600 deploy/config-template/secrets/postgres_password.example "$GARMIN_MCP_CONFIG_DIR/secrets/postgres_password"
   ```

5. Genera la password del database:

   ```bash
   openssl rand -hex 24 > "$GARMIN_MCP_CONFIG_DIR/secrets/postgres_password"
   ```

6. Apri `secrets/keycloak.conf` con un editor.
7. In `db-password` incolla il contenuto di `secrets/postgres_password`.
8. In `bootstrap-admin-username` scrivi un nome, per esempio `bootstrap`. È un amministratore temporaneo: lo cancelli al passo 4.
9. In `bootstrap-admin-password` scrivi una password casuale (`openssl rand -hex 24`).
10. Apri `ip-allowlist.yml`.
11. Sostituisci tutte le regole con questa:

    ```yaml
    rules:
      - cidr: 127.0.0.1/32
        label: local
    ```

12. Apri `application.properties`.
13. Imposta questi tre valori:

    ```properties
    app.security.resource=http://localhost:18090/mcp
    app.security.issuer=http://localhost:18080/realms/garmin-mcp
    app.security.jwk-set-uri=http://localhost:18080/realms/garmin-mcp/protocol/openid-connect/certs
    ```

Lascia `app.security.allowed-subjects` com'è: lo imposti al passo 6.

### Regole per questi file

- **Allowlist:** una regola senza `expires` non scade mai. Con `expires: 2027-01-15` vale fino alla fine di quel giorno (ora di Roma).
- **Allowlist:** l'applicazione ricarica il file entro pochi secondi. Sostituiscilo in modo atomico: scrivi un file nuovo, poi usa `mv`. Un file scritto a metà può essere valido per qualche secondo, per esempio con una regola temporanea senza scadenza.

  ```bash
  cp "$GARMIN_MCP_CONFIG_DIR/ip-allowlist.yml" "$GARMIN_MCP_CONFIG_DIR/ip-allowlist.yml.new"
  # modifica il file .new
  mv "$GARMIN_MCP_CONFIG_DIR/ip-allowlist.yml.new" "$GARMIN_MCP_CONFIG_DIR/ip-allowlist.yml"
  ```

- **`application.properties`:** non aggiungere `server.address`, `server.tomcat.remoteip.*`, `server.forward-headers-strategy` o `management.server.*`. Esporrebbero il server o la porta di health, o indebolirebbero il filtro IP.
- **`application.properties`:** in sviluppo lascia `app.ip-filter.trusted-proxies` non impostata. Con `127.0.0.1` un client locale potrebbe falsificare `X-Forwarded-For`.
- **`jwk-set-uri`:** deve usare `https`. `http` è ammesso solo verso il loopback o verso il nome di un container (senza punti).

## 3. Avvia Keycloak e PostgreSQL

1. Controlla che `GARMIN_MCP_RESOURCE_URL` sia impostata:

   ```bash
   echo "$GARMIN_MCP_RESOURCE_URL"
   ```

   Deve stampare `http://localhost:18090/mcp`. Keycloak la legge **solo al primo avvio** e la scrive nel campo `aud` dei token.

2. Avvia i container:

   ```bash
   docker compose -f deploy/dev/compose.yml up -d --wait
   ```

Keycloak risponde su `http://localhost:18080`, solo sul loopback.

Se la porta 18080 è occupata, esporta `KC_PUBLIC_PORT` con un'altra porta prima di ogni comando `docker compose`. Usa la stessa porta in `issuer`, in `jwk-set-uri` e negli indirizzi di questa guida.

**Importante:** `--import-realm` salta un realm che esiste già. Una modifica successiva a `deploy/keycloak/realm/garmin-mcp-realm.json`, o a `GARMIN_MCP_RESOURCE_URL`, non arriva al database. Devi farla a mano nella console di amministrazione. Per il solo `aud`: **Client scopes** → `garmin:read` → **Mappers** → `mcp-audience` → **Included Custom Audience**.

## 4. Metti in sicurezza l'amministratore

L'amministratore temporaneo ha solo una password e può reimpostare le credenziali del realm `garmin-mcp`. Finché esiste, aggira l'MFA. Sostituiscilo subito.

La console è in inglese. Si apre su `http://localhost:18080/admin/`.

### Crea l'amministratore permanente

1. Entra con l'utente e la password di `bootstrap-admin-*`.
2. Apri **Users** (realm `master`).
3. Premi **Add user**.
4. In **Username** scrivi il nome del nuovo amministratore.
5. Premi **Create**.
6. Apri **Credentials**.
7. Premi **Set password**.
8. Scrivi una password di almeno 14 caratteri.
9. Spegni **Temporary**.
10. Premi **Save**.
11. Conferma con **Save password**.
12. Apri **Role mapping**.
13. Premi **Assign role** e poi **Realm roles**.
14. Seleziona `admin`.
15. Premi **Assign**.
16. Apri **Details**.
17. In **Required user actions** scegli **Configure OTP**.
18. Premi **Save**.
19. Apri il menu utente in alto a destra e premi **Sign out**.
20. Entra con il nuovo amministratore.
21. Nella pagina **Mobile Authenticator Setup** registra il codice QR nella tua app TOTP.
22. Scrivi il codice a sei cifre e premi **Submit**.

### Cancella l'amministratore temporaneo

1. Apri **Users** (realm `master`).
2. Sulla riga dell'amministratore temporaneo apri il menu a destra.
3. Premi **Delete**.
4. Conferma con **Delete**.

### Disattiva il password grant di `admin-cli`

1. Apri **Clients** (realm `master`).
2. Apri `admin-cli`.
3. In **Capability config** togli la spunta a **Direct access grants**.
4. Premi **Save**.

Da ora `kcadm` non può più autenticarsi con la password.

### Attiva la protezione brute force nel realm `master`

1. Apri **Realm settings** (realm `master`).
2. Apri **Security defenses**.
3. Apri **Brute force detection**.
4. In **Brute Force Mode** scegli **Lockout temporarily**.
5. Premi **Save**.

### Rimuovi le credenziali temporanee dal file

1. Apri `secrets/keycloak.conf`.
2. Cancella le righe `bootstrap-admin-username` e `bootstrap-admin-password`.
3. Ricrea il container:

   ```bash
   docker compose -f deploy/dev/compose.yml up -d --force-recreate --wait keycloak
   ```

## 5. Crea l'utente

Il realm `garmin-mcp` ha un solo utente: tu.

1. Nella console premi **Manage realms**.
2. Scegli `garmin-mcp`.
3. Apri **Users**.
4. Premi **Create new user**.
5. Accendi **Email verified**.
6. Compila **Username**, **Email**, **First name** e **Last name**.
7. Premi **Create**.
8. Copia il valore del campo **ID**: serve al passo 6.
9. Apri **Credentials**.
10. Premi **Set password**.
11. Scrivi una password di almeno 14 caratteri.
12. Spegni **Temporary**.
13. Premi **Save**.
14. Conferma con **Save password**.

### Primo login: fallo subito

La passkey è un secondo fattore, dopo la password. Finché non fai il primo login, chiunque conosca la password può registrare la propria passkey.

1. Apri `http://localhost:18080/realms/garmin-mcp/account/`.
2. Entra con utente e password.
3. Nella pagina **Passkey Registration** premi **Register**.
4. Completa la richiesta del browser (PIN o biometria).
5. Se il browser chiede un nome per la passkey, scrivilo.
6. Salva i codici di recupero in un gestore di password o su carta. Non compariranno più.
7. Spunta **I have saved these codes somewhere safe**.
8. Conferma la pagina.

La console dell'account mostra `Anonymous` in alto: è normale.

### Aggiungi TOTP come secondo metodo

1. Nella console dell'account apri **Account security** → **Signing in**.
2. Premi **Set up Authenticator application**.
3. Se richiesto, conferma con la passkey.
4. Registra il codice QR nella tua app TOTP.
5. Scrivi il codice a sei cifre.
6. Premi **Submit**.

Al login successivo puoi scegliere TOTP o un codice di recupero con **Try Another Way**. Un codice TOTP vale una volta sola.

## 6. Avvia l'applicazione

1. In `$GARMIN_MCP_CONFIG_DIR/application.properties` imposta `app.security.allowed-subjects` con l'ID copiato al passo 5.
2. Compila:

   ```bash
   ./mvnw -DskipITs verify
   ```

3. In un terminale dedicato, con `GARMIN_MCP_CONFIG_DIR` impostata, avvia:

   ```bash
   java -jar target/garmin-mcp-*.jar
   ```

4. Da un altro terminale, chiama il server senza token:

   ```bash
   curl -i -X POST http://localhost:18090/mcp
   ```

   Deve rispondere `401` con questo header:

   ```text
   WWW-Authenticate: Bearer resource_metadata="http://localhost:18090/.well-known/oauth-protected-resource/mcp", scope="garmin:read"
   ```

5. Leggi i metadati:

   ```bash
   curl http://localhost:18090/.well-known/oauth-protected-resource/mcp
   ```

   `resource` deve essere `http://localhost:18090/mcp`. `authorization_servers` deve contenere `http://localhost:18080/realms/garmin-mcp`.

6. Controlla la porta interna di health:

   ```bash
   curl http://localhost:18091/actuator/health
   ```

   Deve contenere `"status":"UP"`.

## 7. Collega Claude Code

1. Se avevi aggiunto il server della Fase 0, rimuovilo:

   ```bash
   claude mcp remove garmin-phase0
   ```

2. Aggiungi il server:

   ```bash
   claude mcp add --transport http \
     --client-id garmin-claude-code --callback-port 8765 \
     garmin http://localhost:18090/mcp
   ```

   Il server viene salvato per la cartella corrente (scope `local`). Esegui i passi successivi dalla stessa cartella.

3. Avvia il login:

   ```bash
   claude mcp login garmin
   ```

   Senza un browser sulla stessa macchina, usa `claude mcp login --no-browser garmin`. Apri l'indirizzo stampato e, se richiesto, incolla l'indirizzo di ritorno.

4. Nel browser entra con password e passkey.
5. Controlla il collegamento:

   ```bash
   claude mcp list
   ```

   `garmin` deve risultare `Connected`.

6. Apri `claude` e chiedi di eseguire il tool `phase0_connectivity_check`.

   Deve rispondere `garmin-mcp phase 0 connectivity check: OK`.

## 8. Controllo con MCP Inspector

Inspector parla di default la vecchia versione del protocollo. L'opzione `--protocol-era modern` è obbligatoria: senza, il server risponde `400`.

```bash
npx -y @modelcontextprotocol/inspector@2.21.0 --cli http://localhost:18090/mcp \
  --transport http --protocol-era modern \
  --client-id garmin-claude-code --callback-url http://localhost:8765/callback \
  --method tools/list
```

1. Esegui il comando in un terminale interattivo.
2. Completa il login nel browser.
3. Controlla che l'elenco contenga solo `phase0_connectivity_check`.

Inspector salva i token in `~/.mcp-inspector/`. Se non lo usi per altro, cancella la cartella dopo la prova.

## 9. Durata delle sessioni

| Cosa | Durata |
|---|---|
| Access token | 5 minuti |
| Sessione del browser inattiva | 30 minuti |
| Sessione del browser, al massimo | 10 ore |
| Sessione offline (refresh token di Claude Code) | 30 giorni |

Dopo 30 giorni ripeti `claude mcp login garmin`.

## 10. Fermare e ripartire

Ferma i container e conserva i dati:

```bash
docker compose -f deploy/dev/compose.yml down
```

Cancella anche il database di Keycloak (utenti, amministratore, passkey):

```bash
docker compose -f deploy/dev/compose.yml down -v
```

Dopo `down -v`:

1. Rimetti le righe `bootstrap-admin-*` in `keycloak.conf`.
2. Riparti dal passo 3.
3. Aggiorna `app.security.allowed-subjects` con il nuovo ID.
4. Riavvia l'applicazione.
5. Ripeti `claude mcp login garmin`.

## claude.ai

`deploy/keycloak/garmin-claude-ai.partial.json` crea il client per claude.ai. Non serve in locale. Importalo a mano solo con `ENABLE_ANTHROPIC_CLOUD=true` (realm `garmin-mcp` → **Realm settings** → **Action** → **Partial import**).
