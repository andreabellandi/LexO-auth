# API del primo incremento

Base `/api/v1`, Bearer per endpoint protetti, no-store, errori problem+json con code/requestId.
OpenAPI 3.1 statica in `openapi.json` comprende solo gli endpoint effettivamente presenti.

Flusso browser/CLI HTTP: GET /auth/csrf conserva cookie XSRF-TOKEN; POST /auth/login
con Origin consentito, cookie e X-CSRF-Token. Primo login ritorna passwordChangeToken;
POST /auth/change-password con quel Bearer e newPassword; rifare GET csrf e login ordinario.
La risposta ordinaria contiene accessToken, user, expiresIn, csrfToken e imposta refresh HttpOnly.
Refresh con cookie e CSRF associato alla sessione; GET csrf può rinnovarlo.
Access token solo in memoria. Ogni logout invalida cookie e token della sessione.

Esempio CSRF/login, con BASE_URL, FRONTEND_ORIGIN e file JSON credenziali da storage sicuro:

```sh
curl --fail --silent -c /tmp/lexo-cookies "$BASE_URL/api/v1/auth/csrf" > /tmp/lexo-csrf.json
CSRF_TOKEN=$(jq -r .csrfToken /tmp/lexo-csrf.json)
curl --fail --silent -b /tmp/lexo-cookies -c /tmp/lexo-cookies \
  -H "Origin: $FRONTEND_ORIGIN" -H "X-CSRF-Token: $CSRF_TOKEN" \
  -H 'Content-Type: application/json' --data-binary "@$LOGIN_JSON_FILE" \
  "$BASE_URL/api/v1/auth/login"
```

Usare file temporanei 0600 e distruggerli dopo l'uso; non salvare la risposta JWT in log condivisi.
POST /users richiede initialPassword, username, role; resourceUris opzionale.
GET utenti e catalogo: page 0-based, size default 20 max100. PATCH utenti presence-aware,
campi ammessi username/displayName/email/role/state; If-Match obbligatorio `"version"`;
null consentito per displayName/email. DELETE logica, non autocancellazione admin.
POST /users/{id}/resources e /resources/removals: body {"uris":[...]}, max100, idempotenti.
POST /users/{id}/password-reset: temporaryPassword, revoca tutte le sessioni.
GET /users/{id}/resources consentito al proprietario o admin. /auth/me restituisce profilo live.
Heartbeat ogni30s, scrittura al massimo ogni15s per sessione; online globale entro90s.

Il limite body corrente è 32 KiB, authorization/check 16 KiB. Per catalogo/filtro dividere
in batch piccoli: max1000 elementi non garantisce che ogni batch di IRI lunghe entri in32KiB.
Gli incrementi successivi introdurranno limiti batch dedicati senza modificare le API pubbliche.
