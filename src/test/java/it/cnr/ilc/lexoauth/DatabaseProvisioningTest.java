package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.mock.env.MockEnvironment;
import static org.assertj.core.api.Assertions.*;

class DatabaseProvisioningTest {
    private DatabaseProvisioningProperties settings() {
        return Binder.get(new MockEnvironment()).bindOrCreate("lexo.database.provisioning",DatabaseProvisioningProperties.class);
    }
    @ParameterizedTest @ValueSource(strings={"localhost","127.0.0.1","[::1]"})
    void maintenanceConnectionPreservesLocalHostPortAndTls(String host) {
        var target=DatabaseProvisioner.target("jdbc:postgresql://"+host+":5433/lexo_auth?sslmode=require",settings());
        assertThat(target.database()).isEqualTo("lexo_auth");
        assertThat(target.maintenanceUrl()).isEqualTo("jdbc:postgresql://"+host+":5433/postgres?sslmode=require");
    }
    @ParameterizedTest @ValueSource(strings={
        "jdbc:postgresql://remote.invalid/auth", "jdbc:postgresql:auth", "jdbc:postgresql://localhost/",
        "jdbc:postgresql://localhost/a-b", "jdbc:postgresql://localhost/a%22b", "jdbc:postgresql://localhost/auth/other",
        "jdbc:postgresql://user:secret@localhost/auth", "jdbc:postgresql://localhost/auth#fragment",
        "jdbc:postgresql://localhost/auth?user=other", "jdbc:postgresql://localhost/auth?%70assword=secret",
        "jdbc:postgresql://localhost/auth?PGHOST=remote.invalid", "jdbc:postgresql://localhost/auth?service=other",
        "jdbc:postgresql://localhost/auth?PGDBNAME=other"})
    void rejectsAmbiguousOrRemoteTargetsWithoutExposingUrl(String url) {
        assertThatThrownBy(()->DatabaseProvisioner.target(url,settings())).hasMessage("Automatic database creation requires an allowed local host and a simple database name");
    }
    @Test void explicitDockerHostIsAllowedOnlyWhenConfigured() {
        var config=new DatabaseProvisioningProperties(true,"postgres",null,null,null,java.util.List.of("postgres"));
        assertThat(DatabaseProvisioner.target("jdbc:postgresql://postgres:5432/auth",config).database()).isEqualTo("auth");
    }
    @Test void disablingProvisioningDoesNotConnectToOrValidateRemoteTarget() {
        var env=new MockEnvironment().withProperty("spring.datasource.url","jdbc:postgresql://remote.invalid/auth");
        var config=new DatabaseProvisioningProperties(false,"postgres",null,null,null,java.util.List.of("localhost"));
        DatabaseProvisioner.provision(env,Binder.get(env).bindOrCreate("lexo.database",DatabaseProperties.class),config);
    }
}
