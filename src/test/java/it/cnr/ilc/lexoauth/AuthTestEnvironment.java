package it.cnr.ilc.lexoauth;

import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.postgresql.PostgreSQLContainer;

/** Disposable PostgreSQL per context, or the explicitly supplied disposable TEST_DB_URL. */
final class AuthTestEnvironment {
    static void configure(DynamicPropertyRegistry r) {
        String external=System.getenv("TEST_DB_URL");
        if(external==null) {
            var container=new PostgreSQLContainer("postgres:18");container.start();
            r.add("spring.datasource.url",container::getJdbcUrl);r.add("spring.datasource.username",container::getUsername);
            r.add("spring.datasource.password",container::getPassword);
        } else {
            r.add("spring.datasource.url",()->external);r.add("spring.datasource.username",()->System.getenv("TEST_DB_USERNAME"));
            r.add("spring.datasource.password",()->System.getenv().getOrDefault("TEST_DB_PASSWORD",""));
        }
        r.add("lexo.installation.enabled",()->false);
        r.add("lexo.database.provisioning.enabled",()->false);
        r.add("lexo.issuer",()->"http://localhost:8081");r.add("lexo.audience",()->"lexo-server");
        r.add("lexo.private-key-file",()->TestKeys.PRIVATE.toString());r.add("lexo.active-kid",()->"test-key");
        r.add("lexo.service-key-file",()->TestKeys.SERVICE.toString());r.add("lexo.security.state-key-file",()->TestKeys.STATE.toString());
        r.add("lexo.allowed-origins",()->"http://localhost:3000");r.add("lexo.cookie-secure",()->false);
        r.add("lexo.retention.interval-ms",()->3600000);
    }
}
