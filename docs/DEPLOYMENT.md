# Deploy

Compose include solo LexO-auth, PostgreSQL 17 e proxy locale. PostgreSQL non pubblica porte;
auth è disponibile solo sulla rete backend; il proxy ascolta su loopback e blocca le API interne.
Immagini con tag di linea ricevono patch al rebuild; per produzione pin digest verificati.
Nessuna immagine incorpora chiavi, account o password. Auth esegue con UID 10001,
filesystem read-only e tmpfs /tmp. Provisionare i file segreti con ownership/ACL adeguate.

Per produzione: terminazione TLS gestita, issuer/origin HTTPS, profilo prod, cookie Secure,
DB e rete interna con accesso controllato, TLS diretto o rete privata protetta fra backend,
secret manager persistente. `.env.example` è un esempio: i placeholder non sono valori operativi.
Il Compose fornito è una base di sviluppo, non un deploy produzione verificato.

Variabili: DB_URL, DB_USERNAME, DB_PASSWORD (oppure DB_PASSWORD_FILE nell'immagine),
JWT_PRIVATE_KEY_FILE, JWT_ACTIVE_KID, JWT_ISSUER, JWT_AUDIENCE, LEXO_SERVICE_KEY_FILE,
CORS_ALLOWED_ORIGINS, COOKIE_SECURE, RESOURCE_SYNC_TIMEOUT_SECONDS (default3600);
scadenze documentate in .env.example.
Readiness controlla DB; materiale chiavi mancante/errato impedisce già lo startup.
Liveness e readiness non espongono dettagli. Prometheus richiede chiave servizio.
Counter audit_events_ingested_total e audit_events_duplicate_total disponibili; gli altri
counter applicativi richiesti dalla v1 sono ancora lavoro residuo.

Non è fornito un Compose integrato con LexO-server/GraphDB: l'utente ha escluso le
modifiche e l'integrazione del server da questo intervento. Il backend auth non richiede
né contatta LexO-server per avviarsi.
