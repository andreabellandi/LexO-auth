'use strict';
const form = document.querySelector('#setup');
const message = document.querySelector('#message');
const button = form.querySelector('button');
const messages = {
  INSTALLATION_TOKEN_INVALID: 'Codice non valido o scaduto. Verifica il file sul server; se necessario rinnova il codice.',
  INSTALLATION_COMPLETED: 'L’installazione è già completata o la procedura è disabilitata.',
  RATE_LIMITED: 'Troppi tentativi. Attendi il tempo indicato prima di riprovare.',
  CSRF_INVALID: 'Origine web non autorizzata. Configura CORS_ALLOWED_ORIGINS con l’origine di questa pagina.',
  INVALID_USERNAME: 'Usa un nome utente da 3 a 64 caratteri: lettere, numeri, punto, trattino e underscore.',
  INVALID_PASSWORD: 'La password deve contenere da 12 a 128 caratteri.',
  USERNAME_ALREADY_EXISTS: 'Questo nome utente è già presente. Scegline un altro.'
};
async function status() {
  try {
    const response = await fetch('/api/v1/auth/installation/status', {credentials: 'include', cache: 'no-store'});
    if (!response.ok) throw new Error();
    const state = await response.json();
    form.hidden = !state.installationRequired;
    message.textContent = state.installationRequired ? 'Configurazione iniziale richiesta.' : messages.INSTALLATION_COMPLETED;
  } catch (_) { message.textContent = 'Servizio non disponibile. Riprova più tardi.'; }
}
form.addEventListener('submit', async event => {
  event.preventDefault();
  button.disabled = true;
  message.textContent = 'Creazione dell’amministratore in corso…';
  try {
    const csrfResponse = await fetch('/api/v1/auth/csrf', {credentials: 'include', cache: 'no-store'});
    if (!csrfResponse.ok) throw new Error();
    const csrf = await csrfResponse.json();
    const response = await fetch('/api/v1/auth/installation/administrator', {
      method: 'POST', credentials: 'include', cache: 'no-store',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf.csrfToken,
        'X-LexO-Installation-Token': form.elements.code.value},
      body: JSON.stringify({username: form.elements.username.value, password: form.elements.password.value})
    });
    const result = await response.json();
    if (response.ok) {
      form.reset(); form.hidden = true;
      message.textContent = 'Amministratore creato. Accedi dal front end con le credenziali impostate e cambia la password temporanea.';
    } else {
      message.textContent = messages[result.code] || 'Dati non validi o servizio non disponibile.';
      if (response.status === 429) message.textContent += ' Riprova fra ' + response.headers.get('Retry-After') + ' secondi.';
      if (response.status === 409 && result.code === 'INSTALLATION_COMPLETED') { form.reset(); form.hidden = true; }
    }
  } catch (_) { message.textContent = 'Servizio non disponibile. Verifica lo stato prima di riprovare.'; }
  finally { form.elements.code.value = ''; form.elements.password.value = ''; button.disabled = false; }
});
status();
