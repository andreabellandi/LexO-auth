package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.RetentionProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.*;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import java.util.Map;
import static org.assertj.core.api.Assertions.*;

class RetentionSettingsTest {
    @Test void defaultPolicyMatchesSpecification() {
        var properties=new Binder(new MapConfigurationPropertySource(Map.of()))
                .bindOrCreate("lexo.retention",Bindable.of(RetentionProperties.class));
        assertThat(properties).isEqualTo(new RetentionProperties(true,24,90,24,30,24,1000,60000));
    }
    @Test void invalidDurationsAndUnboundedBatchesAreRejected() {
        try(var factory=jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            assertThat(factory.getValidator().validate(new RetentionProperties(true,0,0,23,0,0,10001,999))).hasSize(7);
            assertThat(factory.getValidator().validate(new RetentionProperties(false,24,90,24,30,24,1000,60000))).isEmpty();
        }
    }
    @Test void explicitDisableAndDurationsBindWithoutChangingSecurityMode() {
        var properties=new Binder(new MapConfigurationPropertySource(Map.of("lexo.retention.enabled","false",
                "lexo.retention.audit-months","36","lexo.retention.batch-size","50")))
                .bindOrCreate("lexo.retention",Bindable.of(RetentionProperties.class));
        assertThat(properties.enabled()).isFalse();assertThat(properties.auditMonths()).isEqualTo(36);
        assertThat(properties.batchSize()).isEqualTo(50);assertThat(properties.sessionDays()).isEqualTo(30);
    }
}
