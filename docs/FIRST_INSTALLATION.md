# Creazione database e prima installazione — 0.14.0

LexO-auth può creare il proprio database PostgreSQL e applicare le migrazioni
all’avvio. PostgreSQL deve essere già installato e avviato, con un ruolo di login
configurato: l’applicazione non installa PostgreSQL e non crea quel ruolo.
LexO-server non viene modificato.

## Database locale

Per il JAR configurare DB_URL, DB_USERNAME e DB_PASSWORD come già previsto,
ad esempio `jdbc:postgresql://localhost:5432/lexo_auth`, oltre alle chiavi e
all’origine web. `DB_CREATE_IF_MISSING=true` è il valore predefinito.

Prima di inizializzare il pool e Flyway, l’applicazione prova ad aprire il database:

1. Se esiste e le credenziali funzionano, prosegue senza CREATE DATABASE.
2. Soltanto in caso di database assente (SQLSTATE 3D000), apre il database di
   manutenzione `postgres`, acquisisce un lock PostgreSQL condiviso fra gli
   avvii concorrenti e crea il database con DB_USERNAME come proprietario.
3. Verifica l’accesso con le credenziali applicative; Flyway crea lo schema e
   conserva la versione applicata. Ai riavvii esegue soltanto migrazioni nuove.

Il ruolo deve poter accedere al database di manutenzione e avere `CREATEDB` se
il database applicativo non esiste. Un database già presente non richiede
CREATEDB. Password errata, servizio indisponibile o permessi insufficienti
bloccano l’avvio con messaggio sanificato; non vengono interpretati come DB vuoto.
Timeout di connessione, socket e query sono quelli DB_* esistenti.

Per evitare CREATEDB sul ruolo applicativo si può configurare un login di
provisioning separato con `DB_CREATION_USERNAME` e `DB_CREATION_PASSWORD_FILE`
(o DB_CREATION_PASSWORD da un secret store). Deve avere CREATEDB e poter
assegnare la proprietà al ruolo DB_USERNAME, quindi SET ROLE su quel ruolo
oppure privilegi amministrativi equivalenti. Il segreto viene letto solo se
serve creare il database. Anche le proprietà dirette
`lexo.database.provisioning.username/password/password-file` sono supportate.

Configurazione aggiuntiva:

| Variabile | Default | Uso |
|---|---|---|
| DB_CREATE_IF_MISSING | true | Disattivare con false per DB gestiti esternamente |
| DB_MAINTENANCE_DATABASE | postgres | Database già esistente per CREATE DATABASE |
| DB_CREATION_ALLOWED_HOSTS | localhost,127.0.0.1,::1 | Host esplicitamente ammessi al provisioning |

L’autocreazione accetta JDBC PostgreSQL con host singolo e nome database
ASCII `[A-Za-z_][A-Za-z0-9_]{0,62}`. Credenziali e parametri che cambiano host,
porta o database nella query JDBC vengono rifiutati. TLS configurato nell’URL
viene conservato. Gli identificatori DDL vengono quotati da PostgreSQL tramite
format(%I), ricevendo nome/proprietario come parametri JDBC.

Compose avvia PostgreSQL 18 con il solo database di manutenzione `postgres`:
il database DB_NAME viene creato da LexO-auth. `postgres` è aggiunto esplicitamente
agli host consentiti perché è il servizio privato dello stesso deployment.
Il Compose di sviluppo conserva la credenziale amministrativa iniziale di
PostgreSQL; un deployment di produzione deve fornire i ruoli e le credenziali
secondo la propria policy. Per credenziali separate usare un overlay dedicato.

## Procedura web

Non esistono utenti/password predefiniti e non viene aggiunto un ruolo INSTALLER.
Alla prima esecuzione web senza amministratori, LexO-auth genera un codice
casuale di 256 bit. Il DB conserva soltanto SHA-256 e scadenza; il codice è
scritto in un file locale privato 0600, mai in log, risposte HTTP o URL.

- JAR: `./data/installation.token`, modificabile con INSTALLATION_TOKEN_FILE.
- Compose: `/var/lib/lexo-auth/installation/code`, in un volume persistente
  dedicato, directory 0700 di proprietà dell’UID 10001.

L’installatore con accesso locale legge il file e apre `/install.html` su
LexO-auth, per esempio `http://localhost:8081/install.html` nel Compose locale.
Inserisce codice, nome del primo admin e password temporanea. L’origine della
pagina deve essere inclusa in CORS_ALLOWED_ORIGINS; COOKIE_SECURE deve riflettere
HTTP locale o HTTPS del deployment. La pagina non conserva le credenziali
in storage del browser e non utilizza dipendenze esterne.

Il codice dura 30 minuti; un riavvio conserva codice e scadenza quando ancora
validi. Se scaduto o perso, il successivo avvio web ne genera uno nuovo. Per
rinnovarlo subito senza avviare un altro server HTTP:

```sh
java -jar target/lexo-auth-0.14.0-SNAPSHOT.jar renew-installation-code
# Oppure, con lo stesso deployment/configurazione:
docker compose run --rm -T lexo-auth renew-installation-code
```

Il nuovo codice viene scritto nel file; il vecchio smette di funzionare.
Il rinnovo non riapre un’installazione completata e non azzera i limiti dei tentativi.

La creazione dell’admin, l’audit e la chiusura dell’installazione fanno parte di
una sola transazione con il lock globale degli amministratori. Richieste
concorrenti o una CLI create-admin contemporanea producono un solo admin.
Dopo il commit, il file consumato viene rimosso; se la rimozione non riesce,
il DB rende comunque il codice inutilizzabile. Un create-admin locale chiude
ugualmente la procedura; l’eventuale vecchio file rimasto è inerte.

L’admin è ACTIVE, senza grant specifici e con mustChangePassword=true.
Non viene aperta una sessione dall’installazione. Segue il flusso esistente:
POST /auth/login restituisce passwordChangeToken; POST /auth/change-password
con quel Bearer cambia password; il nuovo login restituisce il token ordinario.

Il marcatore persistente impedisce riaperture dopo riavvii, admin disabilitati
oppure cancellati logicamente. La migrazione V6 chiude automaticamente la
procedura per database che hanno già un ADMINISTRATOR, qualunque sia lo stato.
Per un ripristino conservare installation_state insieme alle altre tabelle.
Un database nuovo vuoto richiede una nuova installazione. Una copia ancora in
installazione conserva il file privato se si vuole mantenere il codice in corso;
se manca, l’avvio lo sostituisce. Un’installazione già completata non richiede il file.

## API per un front end esterno

| Tipo | Nome | Descrizione |
|---|---|---|
| GET | /api/v1/auth/installation/status | Indica se serve il primo amministratore |
| POST | /api/v1/auth/installation/administrator | Crea il primo admin e chiude l’installazione |

GET è pubblico e restituisce esclusivamente
`{"installationRequired": true}` oppure false. False significa completata o
disabilitata. POST richiede:

- Body JSON con i soli `username` e `password`.
- Header `X-LexO-Installation-Token` con il codice locale.
- Origin consentito, cookie XSRF-TOKEN e header X-CSRF-Token ottenuti da
  GET /api/v1/auth/csrf come token **anonimo**. Usare credentials: include;
  se il browser ha già una sessione refresh valida, utilizzare un contesto anonimo.

201 restituisce il normale profilo User con Location/ETag, senza password,
codice o JWT. L’header di installazione è consentito da CORS soltanto su queste
route. Il codice non autentica utenti e non autorizza API ordinarie/interne.
401 INSTALLATION_TOKEN_INVALID comprende codice assente, errato o scaduto;
403 riguarda CSRF/origine; 409 INSTALLATION_COMPLETED ne impedisce il riuso;
409 USERNAME_ALREADY_EXISTS consente di scegliere un altro username senza
consumare il codice. Dati invalidi: 400/422; PostgreSQL indisponibile: 503.

INSTALLATION_ENABLED=false disattiva la procedura web. La CLI create-admin
resta disponibile localmente. INSTALLATION_TOKEN_TTL_SECONDS è configurabile
fra 300 e 86400. INSTALLATION_ATTEMPT_LIMIT=5 e
INSTALLATION_ATTEMPT_WINDOW_SECONDS=900 limitano i tentativi per IP con contatori
persistenti; 429 include Retry-After. Gli header di proxy non sono usati per
ricostruire l’IP; sul proxy locale gli installer condividono il limite.

Dal0.14.0 anche create-admin rispetta il marcatore permanente di completamento:
se il DB viene alterato esternamente rimuovendo tutti i ruoli amministrativi,
il bootstrap iniziale non crea un secondo amministratore. Eventuale recupero
operativo delle utenze è distinto dalla prima installazione.
I comandi vengono validati prima di avviare Spring/PostgreSQL. Opzioni Spring
nel formato --nome=valore possono precedere o seguire il comando; create-admin
accetta --username nome oppure --username=nome. Comandi ambigui, username
duplicati/mancanti e password nella riga di comando sono respinti senza
echeggiare gli argomenti. I nomi utente uguali ai nomi dei comandi sono validi.
Anche TTL e limiti della prima installazione sono validati prima di creare il DB.
