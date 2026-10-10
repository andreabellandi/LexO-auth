# Architettura

Il servizio è un JAR autonomo con Tomcat embedded e PostgreSQL. Nessun accesso a GraphDB,
nessun codice o dipendenza condivisi con LexO-server. Le risorse sono IRI esatte, mai URL
da scaricare. Solo le API interne con segreto servizio aggiornano il catalogo.

`TokenCodec` firma e verifica token; `LiveIdentity` consulta ledger/sessione/utente;
`AuthorizationService` rivaluta ruolo e tutti i grant in una transazione REPEATABLE READ.
I controlli batch sono query set-based. Non esistono cache positive dei permessi.
I claim JWT non contengono ruolo o grant.

Login, refresh, password, revoche e CRUD usano PostgreSQL transazionale. Il refresh
acquisisce lock in ordine utente, sessione, refresh; il replay committa la revoca prima
di restituire l'errore. Le mutazioni amministrative acquisiscono un advisory lock globale
prima del controllo dell'ultimo admin. Audit amministrativi e dati committano insieme.

Flyway V1 contiene tutte le dodici tabelle della specifica. V2 aggiunge un contatore globale
e revisioni per root/sync, oltre agli indici per lo storico e i cursor dei JWT revocati.
Una sync registra la revisione iniziale e alla finalizzazione modifica solo root che non
sono state aggiornate successivamente. Una radice creata dopo l'inizio viene conservata;
una cancellata incrementalmente dopo l'inizio non viene riattivata dallo staging vecchio.
Sync, mutazioni incrementali e timeout condividono un advisory lock PostgreSQL.

L'ingest audit prepara/valida l'intero batch, ordina gli eventId per evitare deadlock e
usa INSERT ON CONFLICT con confronto del fingerprint canonico. Qualsiasi conflitto
annulla l'intero batch. Lo storico usa keyset (occurred_at,event_id), query parametrica
e visibilità dei dettagli calcolata su tutte le root nella stessa transazione REPEATABLE READ.
I cursor firmati sono legati all'utente, all'endpoint e ai filtri. Le metriche ingest
incrementano solo dopo il commit, non dopo operazioni rollbackate.

V3 aggiunge request_limits: finestre persistenti e lock delle chiavi ordinate.
Le quote sono transazioni indipendenti dal lavoro amministrativo/password/refresh,
mentre fallimento/successo login e contatori login committano insieme. Contatori
login aggregati usano una chiave sentinella separata da quelle HMAC. Il clock DB
impedisce che clock delle istanze discordanti alterino le finestre.
Le metriche di mutazione incrementano in afterCommit; gauge sessioni/presenza leggono
lo stato live con una query ciascuna e restituiscono NaN se il DB non è verificabile.
