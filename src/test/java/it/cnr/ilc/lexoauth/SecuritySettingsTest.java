package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.SecurityProperties;
import it.cnr.ilc.lexoauth.security.*;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.*;

class SecuritySettingsTest {
    static SecurityProperties settings(Path key,int memory,int iterations,int parallelism) {
        return new SecurityProperties(key,memory,iterations,parallelism,5,20,100,900,900,1,30,60,5,900,120,60);
    }
    @Test void argonSettingsRespectMinimumAndConfiguredCost() {
        try(var factory=jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            var validator=factory.getValidator();
            assertThat(validator.validate(settings(TestKeys.STATE,19456,2,1))).isEmpty();
            assertThat(validator.validate(settings(TestKeys.STATE,8192,1,0))).hasSize(3);
        }
        var encoder=new PasswordConfig().passwordEncoder(settings(TestKeys.STATE,20480,3,2));
        String hash=encoder.encode("Una passphrase Unicode 🔐 per verifica");
        assertThat(hash).contains("m=20480,t=3,p=2");
        assertThat(encoder.matches("Una passphrase Unicode 🔐 per verifica",hash)).isTrue();
        assertThat(encoder.matches("password sbagliata",hash)).isFalse();
    }
    @Test void serviceRotationPreservesCsrfCursorAndThrottlePseudonyms() throws Exception {
        Path replacement=Files.createTempFile("lexo-service-rotation-",".secret");
        try {
            byte[] random=new byte[32];new java.security.SecureRandom().nextBytes(random);
            Files.writeString(replacement,Base64.getEncoder().encodeToString(random));
            var old=TestKeys.properties();
            var rotated=new it.cnr.ilc.lexoauth.config.AuthProperties(old.issuer(),old.audience(),old.privateKeyFile(),old.activeKid(),old.previousPublicKeyFiles(),replacement,old.serviceKeyFile(),old.allowedOrigins(),old.cookieSecure(),old.accessTtlSeconds(),old.refreshAbsoluteTtlSeconds(),old.refreshIdleTtlSeconds(),old.presenceOnlineWindowSeconds());
            var first=new Secrets(old,settings(TestKeys.STATE,19456,2,1));
            var second=new Secrets(rotated,settings(TestKeys.STATE,19456,2,1));
            assertThat(first.hmac("csrf","nonce")).isEqualTo(second.hmac("csrf","nonce"));
            assertThat(first.hmac("cursor","scope")).isEqualTo(second.hmac("cursor","scope"));
            assertThat(first.pseudonym("login","maria")).isEqualTo(second.pseudonym("login","maria"));
            assertThat(second.validServiceKey(Files.readString(TestKeys.SERVICE))).isTrue();
            assertThat(first.validServiceKey(Files.readString(replacement))).isFalse();
            assertThatThrownBy(()->new Secrets(old,settings(TestKeys.SERVICE,19456,2,1))).isInstanceOf(IllegalStateException.class);
        } finally { Files.deleteIfExists(replacement); }
    }
    @Test void shortAndMissingStateSecretsAreRejected() throws Exception {
        Path shortKey=Files.createTempFile("lexo-invalid-key-",".secret");
        try {
            Files.writeString(shortKey,Base64.getEncoder().encodeToString(new byte[16]));
            assertThatThrownBy(()->new Secrets(TestKeys.properties(),settings(shortKey,19456,2,1))).isInstanceOf(IllegalStateException.class);
            try(var factory=jakarta.validation.Validation.buildDefaultValidatorFactory()) {
                assertThat(factory.getValidator().validate(settings(null,19456,2,1))).hasSize(1);
            }
        } finally { Files.deleteIfExists(shortKey); }
    }
}
