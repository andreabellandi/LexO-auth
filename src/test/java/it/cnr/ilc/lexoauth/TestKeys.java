package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.AuthProperties;
import java.nio.file.*;
import java.security.KeyPairGenerator;
import java.util.*;

final class TestKeys {
    static final Path PRIVATE;
    static final Path SERVICE;
    static final Path STATE;
    static final String SERVICE_VALUE;
    static {
        try {
            Path dir=Files.createTempDirectory("lexo-auth-test-keys-");
            PRIVATE=dir.resolve("private.pem"); SERVICE=dir.resolve("service.secret");STATE=dir.resolve("state.secret");
            var generator=KeyPairGenerator.getInstance("RSA"); generator.initialize(3072);
            var pair=generator.generateKeyPair();
            Files.writeString(PRIVATE,"-----BEGIN PRIVATE KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(pair.getPrivate().getEncoded())+"\n-----END PRIVATE KEY-----\n");
            SERVICE_VALUE=it.cnr.ilc.lexoauth.security.Secrets.randomToken();
            // Service secrets use the standard Base64 alphabet, refresh tokens URL-safe Base64.
            byte[] service=new byte[32]; new java.security.SecureRandom().nextBytes(service);
            Files.writeString(SERVICE,Base64.getEncoder().encodeToString(service));
            new java.security.SecureRandom().nextBytes(service);Files.writeString(STATE,Base64.getEncoder().encodeToString(service));
            STATE.toFile().deleteOnExit();
            PRIVATE.toFile().deleteOnExit(); SERVICE.toFile().deleteOnExit(); dir.toFile().deleteOnExit();
        } catch(Exception ex) { throw new ExceptionInInitializerError(ex); }
    }
    static AuthProperties properties() {
        return new AuthProperties("http://localhost:8081","lexo-server",PRIVATE,"test-key",List.of(),SERVICE,null,
                List.of("http://localhost:3000"),false,900,604800,43200,90);
    }
}
