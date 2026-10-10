package it.cnr.ilc.lexoauth;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.config.AuthProperties;
import it.cnr.ilc.lexoauth.session.TokenCodec;
import java.nio.file.*;
import java.security.KeyPairGenerator;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.*;

class TokenRotationTest {
    @TempDir static Path directory;
    private static Path replacement;
    private static RSAKey oldPublic,weakPublic;
    @BeforeAll static void keys() throws Exception {
        oldPublic=new RSAKey.Builder((RSAKey)JWK.parseFromPEMEncodedObjects(Files.readString(TestKeys.PRIVATE)))
                .keyID("test-key").build().toPublicJWK();
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(3072);
        var pair=generator.generateKeyPair();
        replacement=Files.createFile(directory.resolve("replacement.pem"),
                java.nio.file.attribute.PosixFilePermissions.asFileAttribute(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
        Files.writeString(replacement,"-----BEGIN PRIVATE KEY-----\n"+
                Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(pair.getPrivate().getEncoded())+"\n-----END PRIVATE KEY-----\n");
        generator.initialize(2048);
        weakPublic=new RSAKey.Builder((java.security.interfaces.RSAPublicKey)generator.generateKeyPair().getPublic()).keyID("weak-key").build();
    }
    private static AuthProperties properties(List<Path> previous) {
        var p=TestKeys.properties();
        return new AuthProperties(p.issuer(),p.audience(),replacement,"replacement-key",previous,p.serviceKeyFile(),
                p.previousServiceKeyFile(),p.allowedOrigins(),p.cookieSecure(),p.accessTtlSeconds(),
                p.refreshAbsoluteTtlSeconds(),p.refreshIdleTtlSeconds(),p.presenceOnlineWindowSeconds());
    }
    private Path publicFile(RSAKey key) throws Exception {
        Path file=Files.createTempFile(directory,"previous-",".json");Files.writeString(file,key.toJSONString());return file;
    }
    @Test void overlappingKeysPreserveAccessAndSetupWhileNewTokensUseNewKid() throws Exception {
        var original=new TokenCodec(TestKeys.properties());
        var access=original.issue(UUID.randomUUID(),UUID.randomUUID(),false);
        var setup=original.issue(UUID.randomUUID(),UUID.randomUUID(),true);
        var rotated=new TokenCodec(properties(List.of(publicFile(oldPublic))));
        assertThat(rotated.verify(access.token(),false)).isEqualTo(original.verify(access.token(),false));
        assertThat(rotated.verify(setup.token(),true).setup()).isTrue();
        assertThatThrownBy(()->rotated.verify(setup.token(),false)).isInstanceOf(ApiException.class);
        var fresh=rotated.issue(UUID.randomUUID(),UUID.randomUUID(),false);
        assertThat(SignedJWT.parse(fresh.token()).getHeader().getKeyID()).isEqualTo("replacement-key");
        assertThat(rotated.verify(fresh.token(),false).jti()).isEqualTo(fresh.jti());
        assertThatThrownBy(()->original.verify(fresh.token(),false)).hasMessage("INVALID_TOKEN");
        assertThat(JWKSet.parse(rotated.jwks()).getKeys()).hasSize(2).allMatch(key->!key.isPrivate());
    }
    @Test void withdrawingPreviousKeyRejectsOldTokensButPreservesNewOnes() throws Exception {
        var original=new TokenCodec(TestKeys.properties());
        var overlap=new TokenCodec(properties(List.of(publicFile(oldPublic))));
        var retired=new TokenCodec(properties(List.of()));
        String old=original.issue(UUID.randomUUID(),UUID.randomUUID(),false).token();
        String fresh=overlap.issue(UUID.randomUUID(),UUID.randomUUID(),false).token();
        assertThatThrownBy(()->retired.verify(old,false)).hasMessage("INVALID_TOKEN");
        assertThat(retired.verify(fresh,false)).isEqualTo(overlap.verify(fresh,false));
        assertThat(JWKSet.parse(retired.jwks()).getKeys()).hasSize(1);
    }
    @Test void minimalPublicJwkIsNormalizedWithoutRemoteCertificateMetadata() throws Exception {
        var imported=new RSAKey.Builder(oldPublic).keyOperations(Set.of(KeyOperation.VERIFY))
                .x509CertURL(java.net.URI.create("https://untrusted.invalid/cert")).build();
        var codec=new TokenCodec(properties(List.of(publicFile(imported))));
        var key=JWKSet.parse(codec.jwks()).getKeyByKeyId("test-key");
        assertThat(key.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(key.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
        assertThat(key.getX509CertURL()).isNull();
    }
    @ParameterizedTest @ValueSource(strings={"private","weak","missing-kid","blank-kid","active-kid","duplicate","algorithm","use","operations"})
    void invalidPreviousKeysPreventStartup(String kind) throws Exception {
        RSAKey key=switch(kind) {
            case "private" -> new RSAKey.Builder((RSAKey)JWK.parseFromPEMEncodedObjects(Files.readString(TestKeys.PRIVATE))).keyID("test-key").build();
            case "weak" -> weakPublic;
            case "missing-kid" -> new RSAKey.Builder(oldPublic).keyID(null).build();
            case "blank-kid" -> new RSAKey.Builder(oldPublic).keyID(" ").build();
            case "active-kid" -> new RSAKey.Builder(oldPublic).keyID("replacement-key").build();
            case "algorithm" -> new RSAKey.Builder(oldPublic).algorithm(JWSAlgorithm.RS512).build();
            case "use" -> new RSAKey.Builder(oldPublic).keyUse(KeyUse.ENCRYPTION).build();
            case "operations" -> new RSAKey.Builder(oldPublic).keyOperations(Set.of(KeyOperation.SIGN)).build();
            default -> oldPublic;
        };
        Path file=publicFile(key);
        assertThatThrownBy(()->new TokenCodec(properties(kind.equals("duplicate")?List.of(file,file):List.of(file))))
                .isInstanceOf(IllegalStateException.class).hasMessage("Invalid previous public JWK");
    }
    @ParameterizedTest @ValueSource(strings={"none","HS256"})
    void A14_unsignedAndPublicKeyHmacConfusionAreRejected(String algorithm) throws Exception {
        var codec=new TokenCodec(TestKeys.properties());
        var valid=SignedJWT.parse(codec.issue(UUID.randomUUID(),UUID.randomUUID(),false).token());
        String forged;
        if(algorithm.equals("none")) forged=new PlainJWT(valid.getJWTClaimsSet()).serialize();
        else {
            var jwt=new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).type(new JOSEObjectType("at+jwt")).keyID("test-key").build(),valid.getJWTClaimsSet());
            jwt.sign(new MACSigner(oldPublic.toRSAPublicKey().getEncoded()));forged=jwt.serialize();
        }
        assertThatThrownBy(()->codec.verify(forged,false)).isInstanceOf(ApiException.class).hasMessage("INVALID_TOKEN");
    }
}
