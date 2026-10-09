# Stato implementazione — incremento 0.2.0

Data: 9 ottobre 2026. Richiesta utente: iniziare il backend; sviluppare solo LexO-auth,
non modificare LexO-server. Repository nuovo in `/Users/andrea/NetBeansProjects/LexO-auth`.

| Area | Stato | Consegna |
|---|---|---|
| Foundation | Implementata | Java21/Boot4.1.1, Maven, Flyway V1+V2, schema, configurazione validata, CLI admin, Docker/Compose/CI |
| Identità | Primo incremento funzionante | Argon2id, setup monouso, JWT RS256, JWKS, refresh/replay, sessioni e revoche reali, CSRF |
| Utenti | Implementata | Quattro ruoli, CRUD, delete logica, password reset, If-Match, serializzazione ultimo admin |
| Autorizzazione | Funzionante | Catalogo upsert/deactivate e sync completa atomica con staging/timeout/revisioni; grant/revoke, match esatto, ruolo live, ALL, filter batch |
| Sessioni amministrative | Implementate | Lista paginata, revoca una/all atomica e idempotente, diagnostica jti revocati con cursor |
| Presenza | Implementata | Heartbeat per sid, online globale distinto, finestra90s |
| Audit | Backend implementato | Ingest batch atomico/idempotente, canonico e sanificato; history propria/globale con cursor e READ live su tutte le root; eventi amministrativi atomici |
| OpenAPI | Implementata per API presenti | Documento3.1 statico e test di corrispondenza alle route |
| Adattamento LexO-server | Non eseguito | Escluso dall'utente; working tree non modificato |
| End-to-end con GraphDB | Non verificato | Richiede adattamento server e ambiente dedicato |

## Lavoro residuo per la v1

- Audit di sicurezza dei guasti/abusi HTTP completo; login success/failure, revoche di sessione,
  replay e denial autorizzativo già registrati. Dettagli amministrativi before/after estesi
  per profili, oltre ai nomi dei campi e alle transizioni ruolo/stato già persistiti.
- Job retention, export/anonimizzazione, backup/restore verificati.
- Rate limit persistenti per refresh/cambio password/API admin, oltre al limiter login attuale;
  backoff progressivo e antiabuso username/IP indipendenti dalla rotazione della chiave servizio.
- Parametri Argon2 configurabili e benchmark; eventuale denylist password offline.
- Ulteriore hardening; limiti batch dedicati, profondità64 e rifiuto chiavi JSON duplicate già presenti.
- Restanti metriche custom, performance e resilienza; counter ingest/duplicate aggiunti con incremento dopo commit.
- Validatore OpenAPI completo/springdoc compatibile, formatter/lint, scanner dipendenze/SAST/segreti CI.
- Verifica container/PostgreSQL17, deployment prod TLS, rotazione, crash/restart e restore.
- Completamento della matrice A01–A40 e dei test L/P/S quando l'integrazione verrà autorizzata.

Le API non implementate non restituiscono successi simulati: sono negate dalla policy.
Non ci sono TODO operativi usati come sostituti di controlli implementati o mock in produzione.

## Consegna di questo incremento

Commit iniziale: `8cc0ade`. Aggiunte10 API REST, OpenAPI aggiornata, migrazione V2 e24 test
d'integrazione aggiuntivi. Totale verificato: **56 test** (17 unitari/contratto,39 integrazione).
Backend delle cinque funzionalità precedentemente rinviate implementato e testato senza
toccare LexO-server. Non è stata realizzata l'outbox RDF del produttore: il test di ingest
usa eventi di prova conformi al contratto, non una simulazione del commit GraphDB.

**LexO-auth completo: NO. Adattamento LexO-server completo: NO (fuori perimetro).
Integrazione end-to-end verificata: NO.** Questo incremento non è un rilascio v1 pronto alla produzione.
