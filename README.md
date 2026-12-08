# LexO-auth

Authentication, user management, and access control for the LexO ecosystem.
It provides secure sessions, role-based permissions, activity auditing, and
user presence through REST APIs.

Built with **Java 21**, **Spring Boot**, and **PostgreSQL 18**.
LexO-server integration is a separate step.

Maintained by [Andrea Bellandi](https://github.com/andreabellandi).

## Run locally

With Docker and Docker Compose installed:

```sh
cp .env.example .env
sh scripts/generate-dev-secrets.sh ./secrets
```

Edit `.env`, choose a unique `JWT_ACTIVE_KID`, and check the deployment settings.
Then run:

```sh
docker compose up --build -d
```

Open `http://localhost:8081/install.html` to create the first administrator using
the temporary code stored in `/var/lib/lexo-auth/installation/code` inside the
application container. There are no default accounts or passwords.

## Build and test

With JDK 21, Maven, and Docker available:

```sh
mvn clean verify
```

## Documentation

- [First installation](docs/FIRST_INSTALLATION.md)
- [API reference](docs/API.md) and [OpenAPI](docs/openapi.json)
- [Deployment](docs/DEPLOYMENT.md)
- [Implementation status and remaining work](docs/IMPLEMENTATION_STATUS.md)
