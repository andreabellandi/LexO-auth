package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.PresenceProperties;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.*;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import static org.assertj.core.api.Assertions.*;

class PresenceSettingsTest {
    @Test void defaultIdleThresholdIsTwoMinutes() {
        var value=new Binder(new MapConfigurationPropertySource(Map.of())).bindOrCreate("lexo.presence",Bindable.of(PresenceProperties.class));
        assertThat(value.idleAfterSeconds()).isEqualTo(120);
    }
    @Test void explicitThresholdBindsSeparatelyFromSessionExpiry() {
        var value=new Binder(new MapConfigurationPropertySource(Map.of("lexo.presence.idle-after-seconds","300")))
                .bindOrCreate("lexo.presence",Bindable.of(PresenceProperties.class));
        assertThat(value.idleAfterSeconds()).isEqualTo(300);
    }
    @Test void thresholdsBelowWriteIntervalAndExcessiveValuesAreRejected() {
        try(var factory=jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            for(long value:new long[]{0,15,29,86401}) assertThat(factory.getValidator().validate(new PresenceProperties(value))).hasSize(1);
            for(long value:new long[]{30,120,86400}) assertThat(factory.getValidator().validate(new PresenceProperties(value))).isEmpty();
        }
    }
}
