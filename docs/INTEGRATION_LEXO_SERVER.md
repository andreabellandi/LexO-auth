# Contratto di integrazione con LexO-server

La migrazione Flyway V7 aggiunge i tipi `TEXT`, `CORPUS` e `WORDNET` alle
risorse assegnabili. Il contratto usa sempre l'IRI esatta, anche per i tipi
`LEXICON` e `DICTIONARY`. Configurazione e perimetro delle route protette
sono documentati in `docs/authentication.md` del repository LexO-server.

Requisito aggiuntivo del 10 ottobre 2026: in SECURED lo storico RDF sarà
configurabile; in STANDALONE dovrà essere disattivo. Le combinazioni, il flag
proposto e la gestione outbox sono nel [piano dedicato](HISTORY_CONFIGURATION_PLAN.md).
Il selettore non è ancora implementato e non disattiverà i controlli di sicurezza
o gli audit prodotti direttamente da LexO-auth.

Endpoint auth disponibili:

- GET /.well-known/jwks.json: RSA pubbliche.
- POST /api/v1/internal/tokens/introspect: service key più JWT utente.
- POST /api/v1/internal/authorization/check: operation e resourceUris, policy ALL.
- POST /api/v1/internal/authorization/filter: filtro READ set-based.
- POST /api/v1/internal/resources/upsert e /deactivate: catalogo verificato dal chiamante.
- POST /api/v1/internal/resources/sync/start, /batch, /complete: enumerazione completa con staging persistente.
- GET /api/v1/internal/tokens/revoked: lista paginata dei jti revocati ancora non scaduti.
- POST /api/v1/internal/audit-events: ingestione atomica/idempotente dei batch outbox.

`X-LexO-Service-Key` contiene il valore Base64 del file segreto, senza newline.
Autorizzazione valida ma negata risponde 200 allowed=false; token inattivo 401;
DB indisponibile 503. Nessuna identità accettata nel body. I DTO respingono campi ignoti.
READ/WRITE/LOCK richiedono 1–100 IRI uniche; ROOT_MANAGE/ADMIN_ONLY lista vuota e admin.
Il filtro accetta 1–1000 IRI entro4MiB; mantenere le root di un
elemento multiproprietario solo se tutte ammesse.

Risoluzione delle appartenenze RDF, CAS degli stati, revised immutabile e differenza tra
transizioni di EDITOR e REVIEWER restano responsabilità di LexO-server. L'autorizzazione
LOCK non effettua né simula una transizione RDF.
Una sola sync OPEN è ammessa; ritentare lo stesso batch è idempotente, dati divergenti
per lo stesso syncId/URI danno409. Non chiamare complete prima di aver enumerato tutto il
repository autorevole: il segreto servizio abilita questa dichiarazione di completezza.
Una enumerazione completa vuota, finalizzata senza batch, disattiva i root precedenti.
Gli aggiornamenti incrementali successivi a start prevalgono sul vecchio snapshot.
Run scaduti sono ABORTED e non cambiano il catalogo; avviare un nuovo UUID per riprovare.

Eventi RDF: actorUserId, actorUsername e sessionId provengono dal contesto verificato al
commit; operationId raggruppa il batch. L'endpoint accetta COMMITTED, FAILED, PARTIAL per
tracciare gli esiti reali delle sotto-operazioni; non sostituisce l'outbox transazionale.
La conferma200 avviene dopo il commit auth. Un409/422 annulla l'intero batch e va corretto,
senza scartare gli eventi localmente. La consegna reale e crash recovery del produttore
LexO-server non sono implementati o verificati in questo repository.
