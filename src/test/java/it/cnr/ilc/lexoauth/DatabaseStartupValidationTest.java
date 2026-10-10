package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.DatabaseStartupValidation;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import static org.assertj.core.api.Assertions.*;

class DatabaseStartupValidationTest {
    private final AtomicInteger initializations=new AtomicInteger();
    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner().withBean("initializations",AtomicInteger.class,()->initializations)
                .withUserConfiguration(DatabaseStartupValidation.class,NetworkInitializer.class)
                .withPropertyValues("lexo.database.provisioning.enabled=false");
    }
    @Configuration(proxyBeanMethods=false)
    static class NetworkInitializer {
        @Bean Object networkDependentService(AtomicInteger initializations) {
            initializations.incrementAndGet();return new Object();
        }
    }
    @ParameterizedTest @ValueSource(strings={
        "spring.datasource.url=jdbc:postgresql://unreachable.invalid/auth?socketTimeout=0",
        "spring.datasource.url=jdbc:postgresql://unreachable.invalid/auth?connectTimeout=0",
        "spring.datasource.url=jdbc:postgresql://unreachable.invalid/auth?%73ocketTimeout=0",
        "spring.datasource.hikari.jdbc-url=jdbc:postgresql://unreachable.invalid/auth?socketTimeout=0"})
    void unsafeUrlFailsBeforeNetworkDependentBeans(String property) {
        runner().withPropertyValues(property).run(context->{
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasMessageContaining("Configure database timeouts through DB_*");
            assertThat(initializations.get()).isZero();
        });
    }
    @ParameterizedTest @ValueSource(strings={"lexo.database.pool-timeout-ms=0",
        "lexo.database.validation-timeout-ms=3000","lexo.database.socket-timeout-seconds=5"})
    void invalidTimeoutsFailBeforeNetworkDependentBeans(String property) {
        runner().withPropertyValues(property).run(context->{
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasMessageContaining("Invalid database timeout configuration");
            assertThat(initializations.get()).isZero();
        });
    }
    @ParameterizedTest @ValueSource(strings={"lexo.installation.token-ttl-seconds=299",
        "lexo.installation.token-ttl-seconds=86401","lexo.installation.attempt-limit=0",
        "lexo.installation.attempt-window-seconds=59"})
    void invalidInstallationConfigurationFailsBeforeNetworkDependentBeans(String property) {
        runner().withPropertyValues(property).run(context->{
            assertThat(context).hasFailed();assertThat(context.getStartupFailure()).hasMessageContaining("Invalid installation configuration");
            assertThat(initializations.get()).isZero();
        });
    }
    @Test void validDefaultsAndTlsUrlAllowNormalBeanInitialization() {
        runner().withPropertyValues("spring.datasource.url=jdbc:postgresql://db.invalid/auth?sslmode=verify-full")
                .run(context->{assertThat(context).hasNotFailed();assertThat(initializations.get()).isEqualTo(1);});
    }
}
