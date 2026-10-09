# Stato implementazione — incremento 0.1.0

Data: 9 ottobre 2026. Richiesta utente: iniziare il backend; sviluppare solo LexO-auth,
non modificare LexO-server. Repository nuovo in `/Users/andrea/NetBeansProjects/LexO-auth`.

| Area | Stato | Consegna |
|---|---|---|
| Foundation | Implementata | Java21/Boot4.1.1, Maven, Flyway V1, schema completo, configurazione validata, CLI admin, Docker/Compose/CI |
| Identità | Primo incremento funzionante | Argon2id, setup monouso, JWT RS256, JWKS, refresh/replay, sessioni e revoche reali, CSRF |
| Utenti | Implementata | Quattro ruoli, CRUD, delete logica, password reset, If-Match, serializzazione ultimo admin |
| Autorizzazione | Primo incremento funzionante | Catalogo upsert/deactivate, grant/revoke, match esatto, ruolo live, policy ALL, filter batch |
| Presenza | Implementata | Heartbeat per sid, online globale distinto, finestra90s |
| Audit | Parziale | Eventi amministrativi nella stessa transazione; security login failure/replay/denial |
| OpenAPI | Implementata per API presenti | Documento3.1 statico e test di corrispondenza alle route |
| Adattamento LexO-server | Non eseguito | Escluso dall'utente; working tree non modificato |
| End-to-end con GraphDB | Non verificato | Richiede adattamento server e ambiente dedicato |

## Lavoro residuo per la v1

- Sync iniziale staging/batch/finalizzazione atomica e timeout dei run interrotti.
- API revoked tokens, sessioni amministrative e revoca selettiva da admin.
- Ingestione audit RDF idempotente e atomica, JSON canonico, redazione/troncamento64KiB.
- History personale/globale con cursor e redazione after/before sulla base del READ attuale.
- Audit di sicurezza completo di tutte le revoche/login success/guasti; dettagli before/after
  amministrativi estesi, oltre ai metadati già persistiti.
- Job retention, export/anonimizzazione, backup/restore verificati.
- Rate limit persistenti per refresh/cambio password/API admin, oltre al limiter login attuale;
  backoff progressivo e antiabuso username/IP indipendenti dalla rotazione della chiave servizio.
- Parametri Argon2 configurabili e benchmark; eventuale denylist password offline.
- Limiti di batch dedicati per catalogo/filtro, profondità JSON tipizzata e hardening ulteriore.
- Metriche custom richieste (attualmente Actuator/HTTP/Prometheus), performance e resilienza.
- Validatore OpenAPI completo/springdoc compatibile, formatter/lint, scanner dipendenze/SAST/segreti CI.
- Verifica container/PostgreSQL17, deployment prod TLS, rotazione, crash/restart e restore.
- Completamento della matrice A01–A40 e dei test L/P/S quando l'integrazione verrà autorizzata.

Le API non implementate non restituiscono successi simulati: sono negate dalla policy.
Non ci sono TODO operativi usati come sostituti di controlli implementati o mock in produzione.

**LexO-auth completo: NO. Adattamento LexO-server completo: NO (fuori perimetro).
Integrazione end-to-end verificata: NO.** Questo incremento non è un rilascio v1 pronto alla produzione.
