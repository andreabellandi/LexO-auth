# Stato implementazione — incremento 0.3.0

Data: 10 ottobre 2026. Richiesta utente: iniziare il backend; sviluppare solo LexO-auth,
non modificare LexO-server. Repository nuovo in `/Users/andrea/NetBeansProjects/LexO-auth`.

| Area | Stato | Consegna |
|---|---|---|
| Foundation | Implementata | Java21/Boot4.1.1, Maven, Flyway V1–V3, schema, configurazione validata, CLI admin, Docker/Compose/CI |
| Identità | Primo incremento funzionante | Argon2id configurabile, throttling persistente/backoff, HMAC di stato indipendente, setup monouso, JWT RS256, JWKS, refresh/replay, sessioni e revoche reali, CSRF |
| Utenti | Implementata | Quattro ruoli, CRUD, delete logica, password reset, If-Match, serializzazione ultimo admin |
| Autorizzazione | Funzionante | Catalogo upsert/deactivate e sync completa atomica con staging/timeout/revisioni; grant/revoke, match esatto, ruolo live, ALL, filter batch |
| Sessioni amministrative | Implementate | Lista paginata, revoca una/all atomica e idempotente, diagnostica jti revocati con cursor |
| Presenza | Implementata | Heartbeat per sid, online globale distinto, finestra90s |
| Audit | Backend implementato | Ingest batch atomico/idempotente, canonico e sanificato; history propria/globale con cursor e READ live su tutte le root; eventi amministrativi atomici, before/after profili e rifiuti HTTP sanitizzati |
| Metriche | Implementate | Counter richiesti lato auth, gauge live sessioni/online, conteggio dopo commit e nessuna label identificativa |
| OpenAPI | Implementata per API presenti | Documento3.1 statico e test di corrispondenza alle route |
| Adattamento LexO-server | Non eseguito | Escluso dall'utente; working tree non modificato |
| End-to-end con GraphDB | Non verificato | Richiede adattamento server e ambiente dedicato |

## Lavoro residuo per la v1

- Completare audit degli abusi intercettati prima della security chain (body limit,
  preflight e guasti precoci); estendere ulteriormente la matrice di sicurezza HTTP.
- Job retention per audit/sicurezza/contatori, export/anonimizzazione, backup/restore verificati.
- Benchmark Argon2 e limiti sotto carico; eventuale denylist password offline.
- Performance e resilienza, kill/restart durante refresh/ingest, rotazione RSA e restore.
- Validatore OpenAPI completo/springdoc compatibile, formatter/lint, scanner dipendenze/SAST/segreti CI.
- Deployment produzione TLS/ACL e verifica remota CI; la build e il Compose locale sono verificati.
- Completamento della matrice A01–A40 e dei test L/P/S nel rispettivo perimetro;
  integrazione con LexO-server esclusa dall'utente.

PostgreSQL18 è accettato dall'utente e il riferimento di Compose/Testcontainers/CI.
Non è richiesta una verifica PostgreSQL17.

Le API non implementate non restituiscono successi simulati: sono negate dalla policy.
Non ci sono TODO operativi usati come sostituti di controlli implementati o mock in produzione.

## Consegna di questo incremento

Precedenti commit: `8cc0ade` e `11cc91b`. Incremento0.3.0: nessuna nuova route REST;
completate protezioni/metriche delle API già presenti, migrazione V3, nuova chiave di
stato, costi Argon2 configurabili e before/after delle patch profilo. Aggiunti14 test:
**70 test superati** (20 unitari/contratto,50 integrazione con PostgreSQL18.6 via Docker).
Build multistage e Compose reale verificati; smoke HTTP/CLI ripetibile comprende
startup senza account, bootstrap idempotente, CSRF/setup/login, JWKS, autorizzazione,
proxy, presenza/audit, riavvio del processo e logout. CI aggiornata con lo stesso smoke,
ma non ancora eseguita da GitHub. LexO-server non modificato.

**LexO-auth completo: NO. Adattamento LexO-server completo: NO (fuori perimetro).
Integrazione end-to-end verificata: NO.** L'incremento è verificato nel solo backend
Auth e nel suo deploy locale; non è un rilascio v1 pronto alla produzione.
