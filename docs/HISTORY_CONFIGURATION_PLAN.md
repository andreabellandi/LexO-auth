# Piano: storico RDF opzionale in modalità SECURED

Requisito aggiunto dall'utente il 10 ottobre 2026, successivamente alla specifica
LexO-auth v1.1. La precisazione dell'utente prevale sulla previsione originale
di audit RDF sempre obbligatorio in SECURED (§1.4 e relative sezioni audit/outbox).
Questo documento descrive lavoro pianificato, non funzionalità già implementate.

## Configurazioni ammesse

| Modalità LexO-server | Storico RDF | Comportamento |
|---|---|---|
| STANDALONE | Disattivo | LexO-server autonomo con GraphDB, senza LexO-auth/PostgreSQL né chiamate ai servizi auth |
| SECURED | Disattivo | Utenti, sessioni e autorizzazioni tramite LexO-auth; nessuna nuova registrazione dello storico RDF |
| SECURED | Attivo | Utenti, sessioni e autorizzazioni tramite LexO-auth; storico RDF con outbox transazionale e ingestione in LexO-auth |
| STANDALONE | Attivo | Configurazione non valida: avvio rifiutato con errore esplicito |

La modalità STANDALONE mantiene anche l'opzione FULL/READ_ONLY prevista dalla
specifica. L'assenza dello storico non cambia le validazioni dei dati, il workflow
degli stati o, in SECURED, i controlli di identità, ruolo e permessi URI.

## Configurazione proposta per LexO-server

```properties
lexo.security.mode=SECURED
lexo.history.enabled=false
```

Variabile d'ambiente equivalente proposta: `LEXO_HISTORY_ENABLED`.
La nuova proprietà ammetterà solo `true`/`false`, senza distinzione di maiuscole.
Se assente, il default proposto conserva la specifica precedente: `false` in
STANDALONE, `true` in SECURED. Valori invalidi e STANDALONE con `true` impediranno
l'avvio; nessuna disattivazione silenziosa di una configurazione incompatibile.
La scelta sarà acquisita all'avvio e richiederà riavvio per modificarla; REST,
header, token e parametri di richiesta non potranno cambiarla.

## Perimetro e comportamento

- Il flag riguarda la registrazione delle operazioni RDF in LexO-server
  (CREATE, UPDATE, DELETE, LOCK, UNLOCK, STATUS_CHANGE e relativi snapshot).
  Gli audit di autenticazione, sicurezza e amministrazione prodotti da LexO-auth
  restano distinti e conservano le regole già implementate.
- In SECURED con storico disattivo, non saranno generati nuovi eventi RDF né
  nuove voci outbox. Introspezione, autorizzazione, catalogo e revoche rimarranno
  operativi; indisponibilità auth continuerà a negare le operazioni protette.
- In SECURED con storico attivo, mutazione RDF e inserimento outbox resteranno
  atomici; consegna, retry e deduplica useranno il contratto auth esistente.
  Non sarà consentito proseguire senza storico in caso di errore di registrazione.
- Disattivare lo storico non cancellerà gli eventi già salvati e non ricostruirà
  retroattivamente quelli del periodo disattivo. La consultazione dei dati già
  presenti in LexO-auth manterrà i controlli READ e le regole di visibilità.
- Gli eventi già accodati prima della disattivazione saranno conservati e
  consegnati in SECURED. Passando a STANDALONE, il dispatcher sarà inattivo senza
  chiamate auth; gli eventi pendenti resteranno conservati per la successiva
  riattivazione in SECURED.

## Passi di implementazione

1. Confermare il contratto del flag nei documenti di deploy e nelle matrici di test;
   mantenere le API di ingestione e consultazione auth già disponibili.
2. Nel futuro adattamento LexO-server, validare insieme modalità e flag all'avvio;
   condizionare produttore storico e outbox, preservando i controlli SECURED.
3. Verificare i tre deploy ammessi e il rifiuto del quarto, incluse transizioni
   dopo riavvio, dati preesistenti e consegna degli eventi pendenti.

Il passo 2 richiederà modifiche a LexO-server: resta fuori dall'attuale incarico
di sviluppo del solo LexO-auth. Nessun codice LexO-server viene modificato con
questo aggiornamento del piano.

## Criteri di accettazione da aggiungere

| Caso | Verifica richiesta |
|---|---|
| H01 | STANDALONE con storico disattivo funziona senza Auth/PostgreSQL e senza chiamate auth, sia FULL sia READ_ONLY |
| H02 | STANDALONE con storico attivo fallisce all'avvio con errore di configurazione |
| H03 | SECURED senza storico mantiene login, permessi live e revoche; mutazioni RDF non creano eventi/outbox |
| H04 | SECURED con storico registra attore verificato, esito e snapshot; rollback/crash/retry non perdono né duplicano eventi |
| H05 | Proprietà assente applica i default descritti; valori invalidi impediscono l'avvio; richieste HTTP non cambiano il flag |
| H06 | Disattivazione dopo riavvio preserva storico e outbox preesistenti; nessun backfill automatico; consegna pendente solo in SECURED |
| H07 | Guasto auth in SECURED nega le operazioni protette anche con storico disattivo; gli audit auth restano operativi |

Le verifiche RDF/end-to-end della specifica saranno condizionate all'attivazione
dello storico. I test di autenticazione/autorizzazione resteranno obbligatori
in entrambe le configurazioni SECURED. H01–H07 sono pianificati, non eseguiti.
