# Contratto per futura integrazione

LexO-server non è stato modificato. Nessuna protezione delle sue API RDF è stata attivata.

Endpoint auth disponibili:

- GET /.well-known/jwks.json: RSA pubbliche.
- POST /api/v1/internal/tokens/introspect: service key più JWT utente.
- POST /api/v1/internal/authorization/check: operation e resourceUris, policy ALL.
- POST /api/v1/internal/authorization/filter: filtro READ set-based.
- POST /api/v1/internal/resources/upsert e /deactivate: catalogo verificato dal chiamante.

`X-LexO-Service-Key` contiene il valore Base64 del file segreto, senza newline.
Autorizzazione valida ma negata risponde 200 allowed=false; token inattivo 401;
DB indisponibile 503. Nessuna identità accettata nel body. I DTO respingono campi ignoti.
READ/WRITE/LOCK richiedono 1–100 IRI uniche; ROOT_MANAGE/ADMIN_ONLY lista vuota e admin.
Il filtro accetta 1–1000 IRI entro il limite di body corrente; mantenere le root di un
elemento multiproprietario solo se tutte ammesse.

Risoluzione delle appartenenze RDF, CAS degli stati, revised immutabile e differenza tra
transizioni di EDITOR e REVIEWER restano responsabilità di LexO-server. L'autorizzazione
LOCK non effettua né simula una transizione RDF.
Sync completa staging/finalizzazione, lista token revocati e ingest audit sono prossimi
incrementi: i loro endpoint sono attualmente negati. Non simulare consegna audit riuscita.
