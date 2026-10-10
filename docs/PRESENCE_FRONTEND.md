# Presenza globale per il frontend — 0.11.0

Requisito aggiunto dall'utente il 10 ottobre 2026: mostrare un'icona con il nome
per ogni utente entrato nel sistema, renderla trasparente quando inattivo e
rimuoverla quando termina l'ultima sessione. L'elenco è globale, senza associazioni
a documenti o risorse e senza dipendere da ruoli o grant URI.

## Servizi

Tutte le chiamate richiedono un access token ordinario valido in `Authorization:
Bearer ...`. Sono disponibili a tutti e quattro i ruoli. Setup token e sola service
key non bastano. Il frontend gestisce login, refresh e logout come descritto in
[API.md](API.md); gli access token rimangono in memoria.

| Tipo | Nome | Descrizione |
|---|---|---|
| GET | `/api/v1/presence/online` | Elenco globale degli utenti con almeno una sessione valida, inclusi gli inattivi |
| POST | `/api/v1/presence/heartbeat` | Segnala che il client è collegato, senza azzerare l'inattività |
| POST | `/api/v1/presence/activity` | Segnala un'interazione dell'utente e aggiorna l'attività della propria sessione |

I due POST non richiedono un body e restituiscono204. Il server ricava l'identità
e la sessione dal Bearer, mai da identificatori forniti dal client. Richieste
ravvicinate vengono accorpate: al massimo una scrittura per segnale ogni15s.
La lettura restituisce200 e `Cache-Control: no-store`, ad esempio:

```json
{
  "asOf": "2026-10-10T12:00:00Z",
  "count": 2,
  "users": [
    {"userId": "48af196f-75a9-488d-bb42-90729ed0a7c5", "username": "alice", "displayName": "Alice", "status": "ACTIVE"},
    {"userId": "06f82aeb-e6c5-4c2c-9bcc-f3a79f6b7519", "username": "bob", "displayName": "bob", "status": "IDLE"}
  ]
}
```

`displayName` usa `username` quando manca il nome visualizzato. Ogni persona
compare una sola volta, ordinata per username e ID. Non sono esposti email, IP,
sessioni, credenziali o timestamp di attività personali. `asOf` è l'istante DB
dello snapshot coerente; `count` è il numero di elementi in `users`.

## Collegamento alle icone

1. Dopo il login ordinario, leggere l'elenco e avviare un polling ogni10–30s.
   Un nuovo login è inizialmente `ACTIVE`.
2. Inviare heartbeat circa ogni30s, anche quando l'utente non interagisce.
   Un timer di heartbeat non deve inviare anche activity.
3. Inviare activity su interazioni reali, per esempio tastiera, clic o modifica,
   accorpando gli eventi per limitare le chiamate a circa una ogni15s. Quando
   arriva una nuova interazione dopo una pausa, inviarla subito.
4. Usare `userId` come chiave dell'icona e `displayName` come etichetta; il frontend
   può ricavare le iniziali dal nome. Per `ACTIVE` usare opacità normale, per
   `IDLE` un'opacità ridotta. Il backend non genera immagini o avatar.
5. A ogni snapshot sostituire l'elenco visualizzato: rimuovere le icone assenti.
   Dopo il proprio logout fermare polling/heartbeat/activity e svuotare la vista.

Il passaggio a `IDLE` avviene quando manca attività umana recente oppure un
heartbeat recente nella stessa sessione. Default: attività entro120s, heartbeat
entro90s. Attività aggiorna entrambi i segnali; heartbeat e refresh non aggiornano
l'attività umana. La soglia di inattività si configura con
`PRESENCE_IDLE_AFTER_SECONDS` (30–86400); quella di connessione con
`PRESENCE_ONLINE_WINDOW_SECONDS`. Compose passa entrambe all'applicazione.

Con più browser o schede/sessioni, basta una sessione con entrambi i segnali
recenti per mostrare l'utente `ACTIVE`. Chiudere il browser o interrompere gli
heartbeat lascia l'icona `IDLE` finché esiste una sessione valida. Logout di una
sessione conserva l'icona se ne esistono altre; logout dell'ultima, scadenza,
revoca, reset password, disabilitazione o cancellazione rimuovono l'utente.
Gli altri client vedono il cambiamento al polling successivo: non è previsto
un canale push/SSE/WebSocket.

La durata della sessione è distinta dall'inattività della presenza. Polling,
heartbeat e activity non rinnovano né il termine idle di autenticazione né il
termine assoluto. Il frontend deve continuare il normale flusso refresh se vuole
mantenere il login; una sessione scaduta non può essere riattivata da activity.
Su401 seguire il normale recupero tramite refresh o nuovo login, senza conservare
indefinitamente una vista di presenza vecchia. Su errori temporanei conservare
l'ultimo snapshot segnalando nel frontend che l'elenco non è aggiornato.

## Compatibilità e migrazione

Il contratto di GET online aggiunge `displayName` e `status`. Gli inattivi restano
in elenco: la precedente esclusione dopo90s senza heartbeat (A35 della specifica
originaria) è superata dal nuovo requisito dell'utente. `auth_online_users` conta
ora tutti gli utenti con sessioni valide, inclusi `IDLE`; `auth_active_sessions`
conserva il conteggio delle sessioni valide.

Flyway V5 aggiunge `sessions.last_activity_at`. Per sessioni esistenti usa
`created_at`, perché gli heartbeat precedenti non dimostravano interazioni umane;
le sessioni e le credenziali esistenti rimangono valide. Il frontend precedente
deve aggiungere la chiamata activity per segnalare le interazioni dopo il login.
LexO-server non richiede modifiche per questa estensione di presenza globale.
