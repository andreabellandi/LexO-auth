#!/usr/bin/env python3
"""Real HTTP/CLI smoke test of a fresh, disposable LexO-auth Compose project.

Requires empty users table; generates credentials only in memory/stdin. Caller owns
Compose up/down and test secrets. --recovery stops test services and restores a
snapshot into a new database in the same disposable project, leaving the source intact.
--rotation recreates Auth with synthetic replacement RSA/service keys and overlap overlays.
"""
import argparse
import base64
from contextlib import contextmanager
import http.cookiejar
import http.client
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True)
    parser.add_argument("--override")
    parser.add_argument("--project", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--retention", action="store_true", help="Verify scheduled retention on synthetic expired audit events")
    parser.add_argument("--recovery", action="store_true", help="Verify backup/restore and a real PostgreSQL outage in this disposable project")
    parser.add_argument("--rotation", action="store_true", help="Verify RSA/service overlap and withdrawal with synthetic keys")
    args = parser.parse_args()
    if not args.project.startswith("lexo-auth-") or not any(mark in args.project for mark in ("-test", "-smoke")):
        raise RuntimeError("Use a dedicated lexo-auth-* Compose test project")
    root = Path(__file__).resolve().parents[1]
    compose = ["docker", "compose", "--env-file", str(Path(args.env_file).resolve()), "-f", str(root / "compose.yaml")]
    if args.override:
        compose += ["-f", str(Path(args.override).resolve())]
    compose += ["-p", args.project]

    def command(extra, data=None):
        result = subprocess.run(compose + extra, input=data, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, cwd=root, timeout=90)
        if result.returncode != 0:
            raise RuntimeError("Compose command failed; inspect dedicated container logs")
        return result.stdout

    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    base = args.base_url.rstrip("/")

    def public(path, method="GET", data=None, token=None, csrf=None, expected=200, headers=None):
        supplied = dict(headers or {})
        if token:
            supplied["Authorization"] = "Bearer " + token
        if csrf:
            supplied.update({"Origin": base, "X-CSRF-Token": csrf})
        if data is not None:
            supplied["Content-Type"] = "application/json"
        request = urllib.request.Request(base + path, method=method, headers=supplied,
                                        data=json.dumps(data).encode() if data is not None else None)
        try:
            reply = browser.open(request, timeout=10)
        except urllib.error.HTTPError as error:
            reply = error
        body = reply.read()
        if reply.code != expected:
            raise RuntimeError(f"HTTP smoke failure: {method} {path} expected {expected}, received {reply.code}")
        return json.loads(body) if body and reply.headers.get("Content-Type", "").startswith("application/") else None

    def internal(path, data=None, token=None, expected=200, method="POST", headers=None, service_key=None):
        # Credentials go to curl through stdin, never command-line arguments or output.
        config = f'url = "http://localhost:8081{path}"\nrequest = "{method}"\nsilent\nshow-error\n'
        if path.startswith("/api/v1/internal/"):
            service = service_key if service_key is not None else command(["exec", "-T", "lexo-auth", "cat", "/run/secrets/service_key"]).strip()
            config += 'header = ' + json.dumps("X-LexO-Service-Key: " + service) + "\n"
        if token:
            config += 'header = ' + json.dumps("Authorization: Bearer " + token) + "\n"
        for name, value in (headers or {}).items():
            config += 'header = ' + json.dumps(name + ": " + value) + "\n"
        if data is not None:
            config += 'header = "Content-Type: application/json"\ndata = ' + json.dumps(json.dumps(data)) + "\n"
        result = command(["exec", "-T", "lexo-auth", "curl", "--connect-timeout", "2", "--max-time", "15", "--config", "-", "--write-out", "\n%{http_code}"], config)
        body, status = result.rsplit("\n", 1)
        if int(status) != expected:
            raise RuntimeError(f"Internal smoke failure: {path} expected {expected}, received {status}")
        return json.loads(body) if body else None

    environment = dict(line.split("=", 1) for line in Path(args.env_file).read_text().splitlines() if "=" in line and not line.startswith("#"))
    count = command(["exec", "-T", "postgres", "psql", "--username=" + environment["DB_USERNAME"], "--dbname=" + environment["DB_NAME"], "-Atc", "SELECT count(*) FROM users"]).strip()
    if count != "0":
        raise RuntimeError("Smoke test requires an empty disposable database")
    print("PASS fresh schema; no default users", flush=True)
    startup_validation(compose, root)
    temporary = "Temporary smoke passphrase " + secrets.token_urlsafe(24)
    password = "Changed smoke passphrase " + secrets.token_urlsafe(24)
    if not public("/api/v1/auth/installation/status")["installationRequired"]:
        raise RuntimeError("A fresh database must require installation")
    public("/install.html")
    public("/installation.js")
    public("/installation.css")
    old_code = command(["exec", "-T", "lexo-auth", "cat", "/var/lib/lexo-auth/installation/code"]).strip()
    command(["run", "--rm", "-T", "lexo-auth", "renew-installation-code"])
    code = command(["exec", "-T", "lexo-auth", "cat", "/var/lib/lexo-auth/installation/code"]).strip()
    if code == old_code:
        raise RuntimeError("CLI renewal must replace the old installation code")
    csrf = public("/api/v1/auth/csrf")["csrfToken"]
    public("/api/v1/auth/installation/administrator", "POST", {"username": "old.admin", "password": temporary},
           csrf=csrf, expected=401, headers={"X-LexO-Installation-Token": old_code})
    old_code = None
    created = public("/api/v1/auth/installation/administrator", "POST",
                     {"username": "smoke.admin", "password": temporary}, csrf=csrf, expected=201,
                     headers={"X-LexO-Installation-Token": code})
    if created["role"] != "ADMINISTRATOR" or not created["mustChangePassword"] or "accessToken" in created:
        raise RuntimeError("Installation must create only a temporary-password administrator")
    public("/api/v1/auth/installation/administrator", "POST", {"username": "second.admin", "password": temporary},
           csrf=csrf, expected=409, headers={"X-LexO-Installation-Token": code})
    if public("/api/v1/auth/installation/status")["installationRequired"]:
        raise RuntimeError("Completed installation must remain closed")
    command(["exec", "-T", "lexo-auth", "test", "!", "-e", "/var/lib/lexo-auth/installation/code"])
    code = None
    command(["run", "--rm", "-T", "lexo-auth", "renew-installation-code"])
    command(["exec", "-T", "lexo-auth", "test", "!", "-e", "/var/lib/lexo-auth/installation/code"])
    for _ in range(2):
        command(["run", "--rm", "-T", "lexo-auth", "create-admin", "--username", "smoke.admin"], temporary + "\n")
    print("PASS CLI renewal, old code rejected, first-admin REST, consumed code, closed renewal and idempotent CLI", flush=True)
    csrf = public("/api/v1/auth/csrf")["csrfToken"]
    setup = public("/api/v1/auth/login", "POST", {"username": "smoke.admin", "password": temporary}, csrf=csrf)
    if "accessToken" in setup or not setup.get("passwordChangeRequired"):
        raise RuntimeError("Bootstrap must issue only setup token")
    public("/api/v1/auth/me", token=setup["passwordChangeToken"], expected=401)
    public("/api/v1/auth/change-password", "POST", {"newPassword": password}, token=setup["passwordChangeToken"], expected=204)
    csrf = public("/api/v1/auth/csrf")["csrfToken"]
    login = public("/api/v1/auth/login", "POST", {"username": "smoke.admin", "password": password}, csrf=csrf)
    token = login["accessToken"]
    csrf = login["csrfToken"]
    public("/api/v1/auth/me", token=token)
    public_keys = public("/.well-known/jwks.json")["keys"]
    if any("d" in key for key in public_keys):
        raise RuntimeError("JWKS leaked private key material")
    print("PASS CSRF, setup isolation, password change, ordinary login and public JWKS", flush=True)
    internal("/api/v1/internal/tokens/introspect", token=token)
    internal("/api/v1/internal/resources/upsert", {"resources": [{"uri": "urn:lexo:compose-smoke", "kind": "LEXICON", "label": "Smoke root"}]})
    decision = internal("/api/v1/internal/authorization/check", {"operation": "WRITE", "resourceUris": ["urn:lexo:compose-smoke"]}, token)
    if not decision["allowed"]:
        raise RuntimeError("Admin authorization failed")
    public("/api/v1/internal/tokens/revoked", expected=404)
    public("/actuator/health/readiness", expected=404)
    print("PASS live internal introspection/authorization and proxy isolation", flush=True)
    online = public("/api/v1/presence/online", token=token)
    if online["count"] != 1:
        raise RuntimeError("Presence must count users, not sessions")
    public("/api/v1/presence/heartbeat", "POST", token=token, expected=204)
    user = public("/api/v1/auth/me", token=token)
    public("/api/v1/users/" + user["id"], "PATCH", {"displayName": "Compose smoke admin"}, token,
         headers={"If-Match": '"' + str(user["version"]) + '"'})
    history = public("/api/v1/audit/events", token=token)
    if not history["items"]:
        raise RuntimeError("Administrative audit missing")
    print("PASS presence, profile version and audit history", flush=True)
    live_authorization(public, internal, jar, token, command, environment)
    # Direct backend request: the proxy has its own body cap. Chunked framing must
    # be checked before parsing/mutation even without a declared Content-Length.
    body_request = "body-smoke-" + str(uuid.uuid4())
    internal("/api/v1/auth/login", {"username": "smoke.admin", "password": "synthetic" + " " * 32768},
             expected=413, headers={"Transfer-Encoding": "chunked", "X-Request-ID": body_request})
    cors_request = "cors-smoke-" + str(uuid.uuid4())
    public("/api/v1/auth/login", method="OPTIONS", expected=403, headers={"Origin": "https://untrusted.invalid",
           "Access-Control-Request-Method": "POST", "X-Request-ID": cors_request})
    checks = command(["exec", "-T", "postgres", "psql", "--username=" + environment["DB_USERNAME"],
                      "--dbname=" + environment["DB_NAME"], "-Atc",
                      f"SELECT count(*) FROM security_events WHERE (request_id='{body_request}' AND type='REQUEST_REJECTED' AND reason_code='REQUEST_TOO_LARGE') OR (request_id='{cors_request}' AND type='CORS_REJECTED' AND reason_code='ORIGIN_FORBIDDEN')"]).strip()
    if checks != "2":
        raise RuntimeError("Early HTTP rejections must each produce one security event")
    internal("/api/v1/internal/tokens/introspect", token=token)
    print("PASS chunked body/CORS rejection auditing and active session preservation", flush=True)
    if args.retention:
        expired, recent = str(uuid.uuid4()), str(uuid.uuid4())
        sql = f"""INSERT INTO audit_events(event_id,payload_hash,occurred_at,received_at,event_type,result,source,request_id)
                  VALUES ('{expired}',repeat('a',64),now()-interval '25 months',now()-interval '25 months','UPDATE','COMMITTED','LEXO_SERVER','retention-smoke'),
                         ('{recent}',repeat('b',64),now(),now(),'UPDATE','COMMITTED','LEXO_SERVER','retention-smoke');"""
        psql = ["exec", "-T", "postgres", "psql", "--username=" + environment["DB_USERNAME"],
                "--dbname=" + environment["DB_NAME"], "-v", "ON_ERROR_STOP=1", "-At"]
        command(psql, sql)
        deadline = time.monotonic() + 85
        while time.monotonic() < deadline:
            counts = command(psql, f"SELECT count(*) FILTER (WHERE event_id='{expired}'),count(*) FILTER (WHERE event_id='{recent}') FROM audit_events;").strip()
            if counts == "0|1":
                break
            time.sleep(1)
        else:
            raise RuntimeError("Scheduled retention did not remove only the expired event")
        if "Retention committed" not in command(["logs", "--no-color", "lexo-auth"]):
            raise RuntimeError("Retention commit summary missing")
        internal("/api/v1/internal/tokens/introspect", token=token)
        print("PASS scheduled retention, commit summary and active session preservation", flush=True)
    command(["restart", "lexo-auth"])
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            ready = internal("/actuator/health/readiness", method="GET")
            if ready["status"] == "UP":
                break
        except (RuntimeError, ValueError):
            pass
        time.sleep(1)
    else:
        raise RuntimeError("Readiness did not recover after restart")
    internal("/api/v1/internal/tokens/introspect", token=token)
    print("PASS process restart preserves established session and key material", flush=True)
    public("/api/v1/auth/logout", "POST", token=token, csrf=csrf, expected=204)
    internal("/api/v1/internal/tokens/introspect", token=token, expected=401)
    public("/api/v1/auth/me", token=token, expected=401)
    print("PASS committed logout invalidates established access JWT", flush=True)
    if args.rotation:
        with rotation(command, compose, root, internal, public, jar, password, public_keys, token):
            if args.recovery:
                recovery(command, compose, environment, internal, public, jar, base, password,
                         public("/.well-known/jwks.json")["keys"])
    elif args.recovery:
        recovery(command, compose, environment, internal, public, jar, base, password, public_keys)
    print("COMPOSE SMOKE PASSED (LexO-auth only; PostgreSQL18)", flush=True)


def live_authorization(public, internal, jar, admin_token, command, environment):
    saved_cookies = list(jar)
    first, second = "urn:lexo:compose-smoke", "urn:lexo:compose-smoke-second"
    temporary = "Temporary authorization smoke " + secrets.token_urlsafe(24)
    password = "Changed authorization smoke " + secrets.token_urlsafe(24)
    try:
        internal("/api/v1/internal/resources/upsert", {"resources": [{"uri": second, "kind": "LEXICON"}]})
        editor = public("/api/v1/users", "POST", {"username": "smoke.editor", "initialPassword": temporary,
                        "role": "EDITOR", "resourceUris": [first]}, token=admin_token, expected=201)
        user_administration(public, admin_token, editor, temporary)
        jar.clear()
        csrf = public("/api/v1/auth/csrf")["csrfToken"]
        setup = public("/api/v1/auth/login", "POST", {"username": "smoke.editor", "password": temporary}, csrf=csrf)
        public("/api/v1/auth/change-password", "POST", {"newPassword": password}, token=setup["passwordChangeToken"], expected=204)
        csrf = public("/api/v1/auth/csrf")["csrfToken"]
        login = public("/api/v1/auth/login", "POST", {"username": "smoke.editor", "password": password}, csrf=csrf)
        token, csrf = login["accessToken"], login["csrfToken"]
        global_presence(public, command, environment, token, editor["id"])

        def decision(operation, roots, expected):
            result = internal("/api/v1/internal/authorization/check", {"operation": operation, "resourceUris": roots}, token)
            if result["allowed"] is not expected:
                raise RuntimeError("Live role/grant authorization mismatch")

        decision("WRITE", [first], True)
        decision("WRITE", [first, second], False)
        for index in range(2):
            grant = public("/api/v1/users/" + editor["id"] + "/resources", "POST", {"uris": [first, second]}, token=admin_token)
            if grant["added"] != ([second] if index == 0 else []):
                raise RuntimeError("Grant repetition must be idempotent")
        decision("WRITE", [first, second], True)
        current = public("/api/v1/users/" + editor["id"], token=admin_token)
        public("/api/v1/users/" + editor["id"], "PATCH", {"role": "VIEWER"}, token=admin_token,
               headers={"If-Match": '"' + str(current["version"]) + '"'})
        decision("WRITE", [first, second], False)
        decision("READ", [first, second], True)
        public("/api/v1/users/" + editor["id"] + "/resources/removals", "POST", {"uris": [first]}, token=admin_token)
        decision("READ", [first, second], False)
        filtered = internal("/api/v1/internal/authorization/filter", {"resourceUris": [first, second]}, token)
        identity = internal("/api/v1/internal/tokens/introspect", token=token)
        if filtered["allowedUris"] != [second] or identity["role"] != "VIEWER":
            raise RuntimeError("Filter/introspection did not reflect live grants and role")
        public("/api/v1/auth/logout", "POST", token=token, csrf=csrf, expected=204)
        internal("/api/v1/internal/tokens/introspect", token=token, expected=401)
        if any(person["userId"] == editor["id"] for person in public("/api/v1/presence/online", token=admin_token)["users"]):
            raise RuntimeError("Logout must remove the last session's global icon")
        print("PASS real HTTP: ALL roots, idempotent grants, live role/revocation/filter with the same JWT", flush=True)
    finally:
        jar.clear()
        for cookie in saved_cookies:
            jar.set_cookie(cookie)


def user_administration(public, token, editor, temporary):
    path = "/api/v1/users/" + editor["id"]
    page = public("/api/v1/users?username=SMOKE.EDITOR&role=EDITOR&state=ACTIVE&size=1", token=token)
    if page["total"] != 1 or len(page["items"]) != 1 or page["items"][0]["id"] != editor["id"]:
        raise RuntimeError("User filters must apply before pagination and total")
    empty = public("/api/v1/users?username=smoke.editor&role=VIEWER", token=token)
    if empty["total"] != 0 or empty["items"]:
        raise RuntimeError("User filters must be combined with AND")
    for change in ({"email": "a..b@example.org"}, {"resourceUris": []}):
        public(path, "PATCH", change, token=token, expected=400,
               headers={"If-Match": '"' + str(editor["version"]) + '"'})
    public("/api/v1/users", "POST", {"username": "smoke.bad-role", "initialPassword": temporary, "role": 0}, token=token, expected=400)
    current = public(path, token=token)
    if current != editor:
        raise RuntimeError("Rejected user changes must preserve profile, version and grants")
    public(path, "PATCH", {"displayName": "Smoke editor"}, token=token,
           headers={"If-Match": '"' + str(current["version"]) + '"'})
    public(path, "PATCH", {"displayName": "Stale update"}, token=token, expected=409,
           headers={"If-Match": '"' + str(current["version"]) + '"'})
    print("PASS real HTTP user administration: combined filters, strict roles/profile/fields, stale version rejected", flush=True)


def global_presence(public, command, environment, token, user_id):
    user_id = str(uuid.UUID(user_id))
    psql = ["exec", "-T", "postgres", "psql", "--username=" + environment["DB_USERNAME"],
            "--dbname=" + environment["DB_NAME"], "-v", "ON_ERROR_STOP=1", "-At"]

    def person():
        entries = [p for p in public("/api/v1/presence/online", token=token)["users"] if p["userId"] == user_id]
        if len(entries) != 1 or set(entries[0]) != {"userId", "username", "displayName", "status"}:
            raise RuntimeError("Global presence must expose one icon entry without private fields")
        return entries[0]

    if person()["status"] != "ACTIVE":
        raise RuntimeError("Ordinary login must appear ACTIVE")
    before = command(psql, f"SELECT last_refresh_at,absolute_expires_at FROM sessions WHERE user_id='{user_id}';")
    command(psql, f"UPDATE sessions SET last_activity_at=now()-interval '2 days' WHERE user_id='{user_id}';")
    public("/api/v1/presence/heartbeat", "POST", token=token, expected=204)
    if person()["status"] != "IDLE":
        raise RuntimeError("Heartbeat must keep the idle icon visible without resetting activity")
    public("/api/v1/presence/activity", "POST", token=token, expected=204)
    if person()["status"] != "ACTIVE":
        raise RuntimeError("Human interaction must restore ACTIVE presence")
    after = command(psql, f"SELECT last_refresh_at,absolute_expires_at FROM sessions WHERE user_id='{user_id}';")
    if before != after:
        raise RuntimeError("Presence updates must not extend session expiry")
    print("PASS real HTTP global presence: login ACTIVE, heartbeat preserves IDLE, activity restores ACTIVE", flush=True)


def startup_validation(compose, root):
    # These URLs contain no credentials. Each process must fail before Hikari/Flyway,
    # including the Hikari-specific override which can supersede the main DB URL.
    for property_name in ("spring.datasource.url", "spring.datasource.hikari.jdbc-url"):
        result = subprocess.run(compose + ["run", "--rm", "-T", "--no-deps", "lexo-auth",
            "--" + property_name + "=jdbc:postgresql://unreachable.invalid/auth?socketTimeout=0"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=root, timeout=25)
        output = result.stdout + result.stderr
        if result.returncode == 0 or "Configure database timeouts through DB_*" not in output:
            raise RuntimeError("Unsafe database URL was not rejected by startup preflight")
        if "HikariPool" in output or "org.flywaydb" in output:
            raise RuntimeError("Database initialization ran before startup preflight")
    for arguments, message in (
        (["create-admin", "--username", "smoke.admin", "renew-installation-code"], "Usage:"),
        (["create-admin", "--username", "smoke.admin", "--password=cli-secret-sentinel"], "Usage:"),
        (["--lexo.installation.token-ttl-seconds=299"], "Invalid installation configuration"),
    ):
        result = subprocess.run(compose + ["run", "--rm", "-T", "--no-deps", "lexo-auth"] + arguments,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=root, timeout=25)
        output = result.stdout + result.stderr
        if result.returncode == 0 or message not in output:
            raise RuntimeError("Invalid CLI or installation configuration was not rejected before startup")
        if "HikariPool" in output or "org.flywaydb" in output or "cli-secret-sentinel" in output:
            raise RuntimeError("Invalid startup initialized the database or echoed a CLI secret")
    print("PASS invalid JDBC URLs, ambiguous CLI and installation settings fail before database initialization", flush=True)


@contextmanager
def rotation(command, compose, root, internal, public, jar, password, original_keys, revoked_token):
    jar.clear()
    csrf = public("/api/v1/auth/csrf")["csrfToken"]
    login = public("/api/v1/auth/login", "POST", {"username": "smoke.admin", "password": password}, csrf=csrf)
    old_token, csrf = login["accessToken"], login["csrfToken"]
    page = public("/api/v1/audit/events?limit=1", token=old_token)
    cursor = page.get("nextCursor")
    if len(original_keys) != 1 or not cursor:
        raise RuntimeError("Rotation requires one original key and a paginated audit fixture")
    old_service = command(["exec", "-T", "lexo-auth", "cat", "/run/secrets/service_key"]).strip()
    new_kid = "rotation-" + uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="lexo-auth-rotation-") as directory:
        rotating = Path(directory)
        generated = subprocess.run(["sh", str(root / "scripts/generate-dev-secrets.sh"), str(rotating / "secrets")],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        if generated.returncode:
            raise RuntimeError("Cannot generate synthetic rotation secrets")
        command(["run", "--rm", "-T", "--no-deps", "--user", "0", "--cap-add", "CHOWN",
                 "--cap-add", "DAC_OVERRIDE", "--volume", str(rotating / "secrets") + ":/rotation",
                 "--entrypoint", "sh", "lexo-auth", "-c", "umask 077; "
                 "cp /run/secrets/service_key /rotation/previous_service_key && "
                 "chown 10001:10001 /rotation/*"])
        public_directory = rotating / "public-jwks"
        public_directory.mkdir(mode=0o755)
        public_directory.chmod(0o755)
        (public_directory / "previous.json").write_text(json.dumps(original_keys[0]))
        (public_directory / "previous.json").chmod(0o644)
        env = rotating / "rotation.env"
        env.write_text("JWT_PREVIOUS_PUBLIC_KEYS_DIR=" + str(public_directory) + "\n"
                       "JWT_PREVIOUS_PUBLIC_KEY_FILES=/run/lexo/previous-jwks/previous.json\n"
                       "LEXO_PREVIOUS_SERVICE_KEY_FILE=" + str(rotating / "secrets/previous_service_key") + "\n")
        active = rotating / "active.json"
        active.write_text(json.dumps({"services": {"lexo-auth": {"environment": {"JWT_ACTIVE_KID": new_kid}}},
            "secrets": {"jwt_private": {"file": str(rotating / "secrets/jwt_private.pem")},
                        "service_key": {"file": str(rotating / "secrets/service_key")}}}))
        compose[4:4] = ["--env-file", str(env)]
        compose[-2:-2] = ["-f", str(root / "deploy/compose.rsa-rotation.yaml"),
                         "-f", str(root / "deploy/compose.service-rotation.yaml"), "-f", str(active)]

        def recreate():
            command(["config", "--quiet"])
            command(["up", "--no-build", "--no-deps", "--force-recreate", "-d", "--wait", "--wait-timeout", "60", "lexo-auth"])
            command(["restart", "proxy"])
            wait_public_jwks(public)

        recreate()
        keys = public("/.well-known/jwks.json")["keys"]
        if {key["kid"] for key in keys} != {original_keys[0]["kid"], new_kid} or any("d" in key for key in keys):
            raise RuntimeError("Overlapping JWKS must contain only the two public keys")
        internal("/api/v1/internal/tokens/introspect", token=old_token, service_key=old_service)
        internal("/api/v1/internal/tokens/introspect", token=old_token)
        internal("/api/v1/internal/tokens/introspect", token=revoked_token, expected=401, service_key=old_service)
        public("/api/v1/audit/events?limit=1&cursor=" + urllib.parse.quote(cursor, safe=""), token=old_token)
        refreshed = public("/api/v1/auth/refresh", "POST", csrf=csrf)
        token, csrf = refreshed["accessToken"], refreshed["csrfToken"]
        header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
        if header["kid"] != new_kid:
            raise RuntimeError("Refresh did not issue a token with the replacement key")
        internal("/api/v1/internal/tokens/introspect", token=token, service_key=old_service)
        internal("/api/v1/internal/tokens/introspect", token=token)
        print("PASS RSA/service overlap: old/new credentials, prior revocation, CSRF, cursor and refresh preserved", flush=True)

        withdrawn = rotating / "withdrawn.json"
        withdrawn.write_text(json.dumps({"services": {"lexo-auth": {"environment": {
            "JWT_PREVIOUS_PUBLIC_KEY_FILES": "", "LEXO_PREVIOUS_SERVICE_KEY_FILE": ""}}}}))
        compose[-2:-2] = ["-f", str(withdrawn)]
        recreate()
        keys = public("/.well-known/jwks.json")["keys"]
        if len(keys) != 1 or keys[0]["kid"] != new_kid:
            raise RuntimeError("Withdrawn RSA key still published")
        internal("/api/v1/internal/tokens/introspect", token=old_token, expected=401)
        problem = internal("/api/v1/internal/tokens/introspect", token=token, service_key=old_service, expected=401)
        if problem.get("code") != "INVALID_SERVICE_KEY":
            raise RuntimeError("Withdrawn service secret still accepted")
        internal("/api/v1/internal/tokens/introspect", token=token)
        public("/api/v1/audit/events?limit=1&cursor=" + urllib.parse.quote(cursor, safe=""), token=token)
        public("/api/v1/auth/logout", "POST", token=token, csrf=csrf, expected=204)
        internal("/api/v1/internal/tokens/introspect", token=token, expected=401)
        print("PASS key withdrawal: old credentials denied; new session, cursor and CSRF/logout functional", flush=True)
        # Keep temporary mounts present if the caller runs recovery with this configuration.
        yield


def recovery(command, compose, environment, internal, public, jar, base, password, original_keys):
    """Only synthetic fixtures in a newly bootstrapped, reserved Compose project."""
    jar.clear()
    csrf = public("/api/v1/auth/csrf")["csrfToken"]
    login = public("/api/v1/auth/login", "POST", {"username": "smoke.admin", "password": password}, csrf=csrf)
    old_refresh = next(cookie.value for cookie in jar if cookie.name == "lexo_refresh")
    active = public("/api/v1/auth/refresh", "POST", csrf=login["csrfToken"])
    token, csrf = active["accessToken"], active["csrfToken"]
    user = public("/api/v1/auth/me", token=token)
    other_csrf = internal("/api/v1/auth/csrf", method="GET")["csrfToken"]
    retired = internal("/api/v1/auth/login", {"username": "smoke.admin", "password": password},
                       headers={"Origin": base, "X-CSRF-Token": other_csrf, "Cookie": "XSRF-TOKEN=" + other_csrf})
    internal("/api/v1/auth/logout", token=retired["accessToken"], expected=204)

    db_user, source = environment["DB_USERNAME"], environment["DB_NAME"]
    destination = "restore_" + uuid.uuid4().hex
    dump = "/tmp/" + destination + ".dump"

    def sql(database, query):
        return command(["exec", "-T", "postgres", "psql", "--username=" + db_user,
                        "--dbname=" + database, "-v", "ON_ERROR_STOP=1", "-Atc", query]).strip()

    def snapshot(database):
        tables = sql(database, "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename").splitlines()
        if not tables or any(not name.replace("_", "").isalpha() for name in tables):
            raise RuntimeError("Unexpected restore schema")
        return {name: sql(database, "SELECT count(*),md5(coalesce(string_agg(row_to_json(t)::text,"
                          "E'\\n' ORDER BY row_to_json(t)::text),'')) FROM public." + name + " t") for name in tables}

    def wait_ready():
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                if internal("/actuator/health/readiness", method="GET")["status"] == "UP":
                    return
            except (RuntimeError, ValueError):
                pass
            time.sleep(1)
        raise RuntimeError("Readiness did not recover")

    with tempfile.TemporaryDirectory(prefix="lexo-auth-recovery-") as directory:
        backup = Path(directory)
        # Copy mounted key material without exposing it to stdout or command arguments.
        # The one-off helper owns only synthetic secrets and its temporary bind mount.
        command(["run", "--rm", "-T", "--no-deps", "--user", "0", "--cap-add", "CHOWN",
                 "--cap-add", "DAC_OVERRIDE", "--volume", str(backup) + ":/recovery", "--entrypoint", "sh",
                 "lexo-auth", "-c", "umask 077; cp /run/secrets/jwt_private /recovery/jwt_private.pem && "
                 "cp /run/secrets/service_key /recovery/service_key && cp /run/secrets/state_key /recovery/state_key && "
                 "cp /run/secrets/db_password /recovery/db_password && "
                 "chmod 600 /recovery/* && chown 10001:10001 /recovery/*"])
        command(["stop", "--timeout", "10", "lexo-auth"])
        before = snapshot(source)
        command(["exec", "-T", "postgres", "sh", "-c", 'umask 077; exec pg_dump -U "$1" -d "$2" -Fc -f "$3"',
                 "--", db_user, source, dump])
        command(["exec", "-T", "postgres", "createdb", "--username=" + db_user,
                 "--owner=" + db_user, "--template=template0", destination])
        command(["exec", "-T", "postgres", "pg_restore", "--username=" + db_user, "--dbname=" + destination,
                 "--no-owner", "--no-privileges", "--exit-on-error", "--single-transaction", dump])
        if snapshot(destination) != before:
            raise RuntimeError("Restored table contents differ from snapshot")
        print("PASS pg_dump/pg_restore preserves all public tables in a separate database", flush=True)

        override = backup / "restore.json"
        override.write_text(json.dumps({"services": {"lexo-auth": {"environment": {
            "DB_URL": "jdbc:postgresql://postgres:5432/" + destination}}}, "secrets": {
            "jwt_private": {"file": str(backup / "jwt_private.pem")},
            **{name: {"file": str(backup / name)} for name in ("service_key", "state_key", "db_password")}}}))
        compose[-2:-2] = ["-f", str(override)]
        command(["up", "--no-build", "--no-deps", "--force-recreate", "-d", "--wait", "--wait-timeout", "60", "lexo-auth"])
        command(["restart", "proxy"])
        wait_ready()
        wait_public_jwks(public)
        internal("/api/v1/internal/tokens/introspect", token=token)
        internal("/api/v1/internal/tokens/introspect", token=retired["accessToken"], expected=401)
        restored_user = public("/api/v1/auth/me", token=token)
        if restored_user != user or public("/.well-known/jwks.json")["keys"] != original_keys:
            raise RuntimeError("Restored identity or RSA keys changed")
        if not public("/api/v1/audit/events", token=token)["items"]:
            raise RuntimeError("Restored history missing")
        print("PASS restored key material, identity, audit, live session and prior revocation", flush=True)

        command(["stop", "--timeout", "10", "postgres"])
        try:
            for path, data in (("/api/v1/internal/tokens/introspect", None),
                               ("/api/v1/internal/authorization/check", {"operation": "WRITE",
                                 "resourceUris": ["urn:lexo:compose-smoke"]})):
                problem = internal(path, data, token, expected=503)
                if problem.get("code") != "AUTH_SERVICE_UNAVAILABLE":
                    raise RuntimeError("Database outage must return a sanitized unavailable problem")
            if public("/api/v1/auth/me", token=token, expected=503).get("code") != "AUTH_SERVICE_UNAVAILABLE":
                raise RuntimeError("Public authentication did not fail closed")
            if internal("/actuator/health/readiness", method="GET", expected=503)["status"] != "DOWN":
                raise RuntimeError("Database outage must mark readiness DOWN")
            if internal("/actuator/health/liveness", method="GET")["status"] != "UP":
                raise RuntimeError("Database outage must preserve process liveness")
            print("PASS real PostgreSQL outage: protected APIs 503, readiness DOWN, liveness UP", flush=True)
        finally:
            command(["start", "postgres"])
        wait_ready()
        internal("/api/v1/internal/tokens/introspect", token=token)
        decision = internal("/api/v1/internal/authorization/check", {"operation": "WRITE",
                            "resourceUris": ["urn:lexo:compose-smoke"]}, token)
        if not decision["allowed"]:
            raise RuntimeError("Authorization did not recover after database restart")
        print("PASS database restart recovers readiness and authorization without restarting Auth", flush=True)

        # The consumed ancestor must remain consumed after restoring the refresh ledger.
        internal("/api/v1/auth/refresh", expected=401, headers={"Origin": base, "X-CSRF-Token": csrf,
                 "Cookie": "lexo_refresh=" + old_refresh + "; XSRF-TOKEN=" + csrf})
        internal("/api/v1/internal/tokens/introspect", token=token, expected=401)
        jar.clear()
        csrf = public("/api/v1/auth/csrf")["csrfToken"]
        fresh = public("/api/v1/auth/login", "POST", {"username": "smoke.admin", "password": password}, csrf=csrf)
        public("/api/v1/auth/logout", "POST", token=fresh["accessToken"], csrf=fresh["csrfToken"], expected=204)
        internal("/api/v1/internal/tokens/introspect", token=fresh["accessToken"], expected=401)
        print("PASS restored refresh replay revokes the family; fresh login/logout remain functional", flush=True)


def wait_public_jwks(public):
    # Compose waits for Auth health; nginx has no healthcheck and may still be
    # starting after restart. Retry only this public read, never a mutation.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if public("/.well-known/jwks.json").get("keys"):
                return
        except (urllib.error.URLError, http.client.RemoteDisconnected, OSError, RuntimeError):
            pass
        time.sleep(0.25)
    raise RuntimeError("Public JWKS did not become available after proxy restart")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # HTTP/command helpers use sanitized messages; never print response bodies or credentials.
        print("COMPOSE SMOKE FAILED: " + (str(error) if isinstance(error, RuntimeError) else type(error).__name__), file=sys.stderr)
        sys.exit(1)
