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

Flyway V1 contiene tutte le dodici tabelle della specifica, anche quelle necessarie ai
prossimi incrementi. La loro presenza non implica che tutte le relative API siano implementate.
