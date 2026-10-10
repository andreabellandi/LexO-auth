# LexO-auth

Backend indipendente Java 21 / Spring Boot 4.1.1, PostgreSQL 18 e Flyway.
Implementazione avviata dalla specifica tecnica v1.1 del 9 ottobre 2026.
Incremento 0.14.0: non modifica LexO-server e non costituisce la release v1 completa.

Disponibili: creazione automatica del database locale, prima installazione web/API e bootstrap CLI senza account predefiniti, Argon2id, primo cambio password,
JWT RS256/RSA 3072/JWKS, ledger dei token, refresh rotanti con rilevamento replay,
logout e logout-all, gestione utenti con controllo versione e ultimo admin,
catalogo e grant URI esatti, introspezione e autorizzazione live in batch, presenza.

L'elenco amministrativo degli utenti supporta filtri combinati per username,
ruolo e stato, con conteggio e paginazione coerenti. Creazione e modifica applicano
la stessa validazione del profilo; campi riservati, ruoli numerici e conversioni
automatiche di numeri/booleani in testo sono rifiutati.

Presenza globale: tutti gli utenti con sessioni valide, nome e stato ACTIVE/IDLE,
indipendentemente dalle risorse. Heartbeat e attività sono distinti; gli inattivi
rimangono visibili e logout dell'ultima sessione li rimuove.
[Guida per le icone del frontend](docs/PRESENCE_FRONTEND.md).

Audit amministrativi scritti nella transazione delle modifiche. Disponibili anche revoca
amministrativa delle sessioni, lista JWT revocati, sync completa del catalogo con staging,
ingestione audit RDF idempotente/atomica e storico personale/globale con redazione live.
Disponibili limiti persistenti per login/refresh/cambio password/amministrazione, backoff,
parametri Argon2 configurabili, audit HTTP e metriche di identità. La chiave HMAC dello
stato è indipendente dalla chiave servizio e deve essere persistente.
Disponibile anche un job di retention configurabile per audit, eventi di sicurezza,
ledger scaduti, sessioni e contatori inattivi, con conservazione delle catene refresh.
I rifiuti precoci del body, CORS e firewall sono auditati con errori JSON
sanificati; i body vengono validati interamente entro i limiti prima delle mutazioni.
I tempi di attesa database sono finiti e configurabili; lo smoke di recovery
verifica ripristino delle tabelle/chiavi e indisponibilità PostgreSQL su fixture isolate.
Overlay Compose dedicati consentono la rotazione RSA/service key con sovrapposizione;
lo smoke verifica continuità delle sessioni e ritiro delle vecchie credenziali.
La configurazione DB viene validata prima di pool/migrazioni; la suite verifica
anche scadenza effettiva dell'access token, rinnovo e revoca di tutte le sessioni via HTTP.
L'autenticazione live valuta le scadenze della sessione con il clock PostgreSQL,
come elenco sessioni/presenza; heartbeat e refresh non estendono la scadenza assoluta.
La suite REST copre claim JWT errati/mancanti, service key senza identità utente,
matrice completa dei ruoli, URI esatte e modifiche di ruolo/grant con lo stesso JWT.
Il servizio accetta gli eventi dal futuro connettore: non effettua operazioni RDF.

## Build e test

```sh
export JAVA_HOME=/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home
mvn clean verify
```

`mvn test` esegue i test unitari senza servizi. `mvn verify` richiede Docker e usa un
PostgreSQL 18 sacrificabile tramite Testcontainers. Non usa database di sviluppo.
Il percorso JDK mostrato è quello verificato su questo Mac; altrove impostare il proprio JDK 21.

## Avvio di sviluppo

```sh
cp .env.example .env
sh scripts/generate-dev-secrets.sh ./secrets
# Sostituire JWT_ACTIVE_KID e verificare gli altri valori di .env.
docker compose up --build -d
```

Aprire `http://localhost:8081/install.html` e usare il codice locale presente nel
file `/var/lib/lexo-auth/installation/code` del container. Creare il primo admin
con nome e password temporanea scelti dall’installatore. PostgreSQL deve già
essere disponibile; la creazione del DB richiede CREATEDB.
[Configurazione e procedura per il frontend](docs/FIRST_INSTALLATION.md).
La CLI `create-admin --username nome.admin` rimane disponibile e legge la password
da console/stdin, evitando argomenti e log.
L'API pubblica è su `http://localhost:8081`; il proxy esclude `/internal` e Actuator.
Il primo login restituisce esclusivamente `passwordChangeToken`: cambiarla e rifare login.
Nessuna utenza è creata all'avvio normale.

Su Linux i secret file di Compose devono essere leggibili dall'UID 10001 del container
auth: usare provisioning/ACL del secret store o gruppo controllato, senza rendere le chiavi
leggibili a tutti. Lo script genera file 0600 per uso locale; non modifica permessi globali.

Configurazione, esempi API e limiti in [docs/API.md](docs/API.md),
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), [docs/OPERATIONS.md](docs/OPERATIONS.md),
[docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) e [docs/TEST_REPORT.md](docs/TEST_REPORT.md).
OpenAPI 3.1: [docs/openapi.json](docs/openapi.json).
