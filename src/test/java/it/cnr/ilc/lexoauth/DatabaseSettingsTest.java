package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.DatabaseProperties;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.*;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import static org.assertj.core.api.Assertions.*;

class DatabaseSettingsTest {
    @Test void defaultTimeoutsAreFiniteAndOrdered() {
        var properties=new Binder(new MapConfigurationPropertySource(Map.of()))
                .bindOrCreate("lexo.database",Bindable.of(DatabaseProperties.class));
        assertThat(properties).isEqualTo(new DatabaseProperties(3000,1000,3,10,5));
    }
    @Test void infiniteAndInconsistentTimeoutsAreRejected() {
        try(var factory=jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            var validator=factory.getValidator();
            assertThat(validator.validate(new DatabaseProperties(0,0,0,0,0))).isNotEmpty();
            assertThat(validator.validate(new DatabaseProperties(1000,1000,3,5,5))).hasSize(2);
            assertThat(validator.validate(new DatabaseProperties(3000,1000,3,10,5))).isEmpty();
        }
    }
    @Test void jdbcUrlCannotOverrideValidatedTimeoutsButTlsParametersAreAllowed() {
        var properties=new DatabaseProperties(3000,1000,3,10,5);
        for(String query:new String[]{"socketTimeout=0","connectTimeout=0","%73ocketTimeout=999"})
            assertThatThrownBy(()->properties.validateJdbcUrl("jdbc:postgresql://localhost/auth?"+query))
                    .isInstanceOf(IllegalStateException.class).hasMessageNotContaining("999");
        properties.validateJdbcUrl("jdbc:postgresql://localhost/auth?sslmode=verify-full");
    }
}
