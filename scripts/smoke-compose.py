#!/usr/bin/env python3
"""Real HTTP/CLI smoke test of a fresh, disposable LexO-auth Compose project.

Requires empty users table; generates credentials only in memory/stdin. Does not
start, delete or reset any database. Caller owns Compose up/down and test secrets.
"""
import argparse
import http.cookiejar
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True)
    parser.add_argument("--override")
    parser.add_argument("--project", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--retention", action="store_true", help="Verify scheduled retention on synthetic expired audit events")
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

    def internal(path, data=None, token=None, expected=200, method="POST", headers=None):
        # Credentials go to curl through stdin, never command-line arguments or output.
        config = f'url = "http://localhost:8081{path}"\nrequest = "{method}"\nsilent\nshow-error\n'
        if path.startswith("/api/v1/internal/"):
            service = command(["exec", "-T", "lexo-auth", "cat", "/run/secrets/service_key"]).strip()
            config += 'header = ' + json.dumps("X-LexO-Service-Key: " + service) + "\n"
        if token:
            config += 'header = ' + json.dumps("Authorization: Bearer " + token) + "\n"
        for name, value in (headers or {}).items():
            config += 'header = ' + json.dumps(name + ": " + value) + "\n"
        if data is not None:
            config += 'header = "Content-Type: application/json"\ndata = ' + json.dumps(json.dumps(data)) + "\n"
        result = command(["exec", "-T", "lexo-auth", "curl", "--connect-timeout", "2", "--max-time", "5", "--config", "-", "--write-out", "\n%{http_code}"], config)
        body, status = result.rsplit("\n", 1)
        if int(status) != expected:
            raise RuntimeError(f"Internal smoke failure: {path} expected {expected}, received {status}")
        return json.loads(body)

    environment = dict(line.split("=", 1) for line in Path(args.env_file).read_text().splitlines() if "=" in line and not line.startswith("#"))
    count = command(["exec", "-T", "postgres", "psql", "--username=" + environment["DB_USERNAME"], "--dbname=" + environment["DB_NAME"], "-Atc", "SELECT count(*) FROM users"]).strip()
    if count != "0":
        raise RuntimeError("Smoke test requires an empty disposable database")
    print("PASS fresh schema; no default users", flush=True)
    temporary = "Temporary smoke passphrase " + secrets.token_urlsafe(24)
    password = "Changed smoke passphrase " + secrets.token_urlsafe(24)
    for _ in range(2):
        command(["run", "--rm", "-T", "lexo-auth", "create-admin", "--username", "smoke.admin"], temporary + "\n")
    print("PASS idempotent CLI bootstrap", flush=True)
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
    print("COMPOSE SMOKE PASSED (LexO-auth only; PostgreSQL18)", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # HTTP/command helpers use sanitized messages; never print response bodies or credentials.
        print("COMPOSE SMOKE FAILED: " + (str(error) if isinstance(error, RuntimeError) else type(error).__name__), file=sys.stderr)
        sys.exit(1)
