# Sicurezza

Password Argon2id: sale 16 byte, output 32 byte, memoria 19 MiB, 2 iterazioni, parallelismo 1.
Parametri configurabili con minimi validati; benchmark sotto carico ancora da eseguire.
Password ammesse: 12–128 code point Unicode. Nessun vincolo arbitrario di composizione.

RSA privata persistente >=3072 bit, RS256 esclusivo. Controlli di algoritmo, kid allowlist,
typ, token_use, issuer, audience, tempi e UUID. JWK URL/jku/x5u incorporati sono rifiutati.
Le chiavi precedenti sono file JWK pubblici con kid originale, configurati a startup.
Kid vuoti/duplicati, componenti private, RSA debole e metadati alg/use/key_ops
incompatibili sono respinti. Le JWK precedenti pubblicate includono solo materiale locale
di verifica RSA, kid, alg RS256 e use sig; URL di certificati importati sono esclusi.
Access token registrati nel ledger: una firma valida da sola non consente l'accesso.

Refresh random 256 bit, solo SHA-256 in DB. Rotazione atomica; replay revoca tutti i token
della sessione. Heartbeat e activity non estendono né scadenza assoluta né idle refresh.
Presence/activity usa solo il sid verificato dal Bearer; eventuali identificatori
inviati dal client non possono selezionare altre sessioni. L'elenco globale espone
solo userId/username/displayName/status a utenti con login ordinario valido, per
tutti i ruoli. Non pubblica email, IP o dettagli di sessione; non dipende dai grant URI.
Cookie HttpOnly per refresh, SameSite=Lax, path /api/v1/auth, senza Domain.
CSRF firmato HMAC con nonce e scadenza: anonimo per login, associato al sid per refresh/logout.
Richiesti header X-CSRF-Token, cookie XSRF-TOKEN e Origin/Referer nella allowlist;
Fetch Metadata cross-site rifiutato. CORS con origin esplicite e service key non ammessa dal browser.

In produzione usare `prod`, HTTPS issuer/origin e COOKIE_SECURE=true. Cookie insicuri sono
accettati solo con profilo dev/test; prod e dev/test insieme impediscono lo startup.
Il segreto servizio è Base64 di almeno 32 byte, confronto a tempo costante; una chiave
precedente può coesistere tramite LEXO_PREVIOUS_SERVICE_KEY_FILE. La rotazione della chiave
servizio conserva CSRF/cursor e pseudonimi perché usano LEXO_STATE_KEY_FILE, una
chiave HMAC indipendente, obbligatoria e persistente.

L'applicazione nega route non classificate. La produzione richiede inoltre ACL di rete e
un proxy che non pubblichi endpoint interni o Prometheus. Errori non riportano credenziali,
stack trace o payload. Log strutturati senza request body. Mai token nei parametri URL.
Dal0.12.0 i DTO rifiutano campi sconosciuti, ruoli/enum numerici e coercizioni di
numeri/booleani in stringhe. PATCH utenti mantiene la whitelist specifica e non
accetta password, grant, identificativi o versioni come campi modificabili.
Creazione e modifica usano la stessa validazione displayName/email; le mappe
applicative dell'audit restano dati dinamici con tipi/numeri preservati.
Letture amministrative degli utenti ricontrollano l'identità/ruolo live all'inizio
della transazione e usano uno snapshot coerente per profilo, grant, pagina e totale.
Audit: chiave servizio obbligatoria, browser esclusi, massimo100 eventi/1MiB. Il source è
LEXO_SERVER; gli ID degli attori devono esistere, anche se ora disabilitati/cancellati.
Non si richiede che la sessione sia ancora valida per ricevere un evento consegnato in ritardo.
La veridicità dell'attore e delle root al commit RDF resta responsabilità del chiamante fidato.
Campi password/hash/secret/token/credential e stringhe riconoscibili come JWT, Bearer,
chiavi private o credenziali opache sono oscurati ricorsivamente. La redazione è conservativa
e può oscurare anche lunghe stringhe identificative. Credenziali arbitrarie nascoste in campi
di testo senza indicatori non sono riconoscibili automaticamente: il produttore deve sempre
escluderle dal payload, come richiesto dalla specifica.
Contenuti oltre64KiB vengono ridotti a summary/predicati e flag contentTruncated; il metadato
resta persistito. Il confronto canonico usa il payload originale normalizzato e non pubblica
il fingerprint nello storico. JSON con chiavi duplicate è respinto; profondità massima64,
numeri decimali preservati senza arrotondamento binario.

Uno storico personale mantiene i metadati dopo la perdita di READ; changes/details sono
omessi se manca anche uno solo degli URI owner attivi. Gli admin vedono i dettagli già
sanificati. Le API non consentono update/delete degli audit, neppure agli admin.
Il deploy v1 resta bloccato dai requisiti residui elencati nello stato implementazione.

## Retention0.4.0

La pulizia mantiene gli antenati refresh di sessioni ancora usabili, i contatori
ancora nella finestra e i blocchi attivi; la rilevazione replay resta prioritaria.
Access/challenge conservati almeno24 ore dopo scadenza. Job serializzato sul DB,
rollback atomico e log con soli conteggi dopo commit. Soglie e limiti in
[OPERATIONS.md](OPERATIONS.md); nessuna route di cancellazione audit pubblica.

## Rifiuti HTTP0.5.0

Audit esterno ai limiti body:413 anticipati registrati come REQUEST_REJECTED,
preflight/Origin negati come CORS_REJECTED, browser su servizi interni come
SERVICE_KEY_REJECTED. Body verificato interamente, in byte, prima delle mutazioni,
anche senza Content-Length o con contenuto trailing; soglie in [API.md](API.md).
Il firewall non restituisce messaggi/URL ricevuti:400 INVALID_REQUEST.
Gli errori framework attesi mantengono status400/405/406/415 e payload sanificato;
guasti inattesi usano500 INTERNAL_ERROR, guasti DB503 AUTH_SERVICE_UNAVAILABLE.

I test di guasto verificano che il rifiuto resti tale se anche l'audit non può
accedere al DB; in quel caso compare solo un warning tecnico fisso. Una risposta
già committata non viene riscritta e il guasto viene comunque segnalato all'audit.
Rifiuti di rete, parser HTTP Tomcat o proxy prima dei filtri applicativi restano
osservabili nei rispettivi componenti, non come eventi persistiti da LexO-auth.

## Incremento0.3.0

Argon2id configurabile con minimo19MiB/2/1 validato all'avvio. Chiave HMAC di stato
indipendente e persistente: non deriva più dalla service key. Throttling PostgreSQL
per username/pair/IP sul login e per soggetto/IP su refresh/password/admin; backoff
progressivo e Retry-After calcolato dal tempo DB. Nessun X-Forwarded-For fidato.
Rate limiter per password/admin dopo verifica del Bearer; refresh dopo CSRF; replay
riconosciuto prima del limite per garantire la revoca committata.

I rifiuti HTTP che attraversano la security chain sono auditati con codici fissi,
attore verificato e IP HMAC; login fallito resta nel proprio audit dedicato. In caso
di DB indisponibile la richiesta rimane negata e il log indica indisponibilità audit.
Dal quinto incremento anche i rifiuti body anticipati vengono auditati.
Log HTTP JSON con requestId, route template, status e durata; nessun path/query/body/
header raw. Le patch profilo hanno before/after, inclusi null, sanitizzati e leggibili
solo con le policy dello storico già esistenti. Le metriche hanno nomi fissi senza
username, URI o IP come label e contano le mutazioni solo dopo commit.

## Rotazione0.7.0

Overlay Compose indipendenti per RSA e service key con sovrapposizione. La nuova
privata firma i nuovi JWT; le precedenti pubbliche verificano i token ancora validi.
Il ritiro rimuove immediatamente la chiave dall'allowlist/JWKS. Le revoche persistite
restano vincolanti anche durante la sovrapposizione; cambiare chiavi non riattiva
una sessione revocata. La state key conservata mantiene CSRF, cursor e pseudonimi.
Test crittografici espliciti respingono JWT senza firma e HS256 firmati usando
come segreto il materiale della pubblica RSA (algorithm confusion).

Dal0.13.0 la prima installazione utilizza un codice casuale locale di256 bit,
hash SHA-256 in DB, file0600 e scadenza. Header dedicato, CSRF anonimo e Origin
consentito; limiti persistenti per IP. La creazione del primo admin, l’audit e
il marcatore permanente sono atomici. Il codice non è una service key né un
JWT e non concede accesso alle API ordinarie. Nessun ruolo/password INSTALLER.
La creazione DB è limitata a host esplicitamente consentiti, con identificatori
quotati dal server; credentiali di provisioning separate facoltative.
