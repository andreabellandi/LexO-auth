FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -B -ntp dependency:go-offline
COPY src src
RUN mvn -B -ntp -DskipTests package

FROM eclipse-temurin:21-jre
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 lexo && useradd --uid 10001 --gid lexo --no-create-home lexo
WORKDIR /app
RUN mkdir -p /var/lib/lexo-auth/installation && chown 10001:10001 /var/lib/lexo-auth/installation && chmod 0700 /var/lib/lexo-auth/installation
COPY --from=build /build/target/lexo-auth-*.jar /app/app.jar
COPY scripts/container-entrypoint.sh /app/entrypoint.sh
USER 10001:10001
EXPOSE 8081
ENTRYPOINT ["sh", "/app/entrypoint.sh"]
