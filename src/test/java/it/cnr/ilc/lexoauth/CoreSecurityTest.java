package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.session.TokenCodec;
import it.cnr.ilc.lexoauth.user.Role;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import java.nio.file.Files;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.*;

class CoreSecurityTest {
    private TokenCodec tokens;
    @BeforeEach void setup() throws Exception { tokens=new TokenCodec(TestKeys.properties()); }
    @Test void A13_unicodePasswordAndCanonicalUsername() {
        Validation.password("Una frase 🔐 molto lunga e sicura");
        assertThat(Validation.username("Maria.Rossi")).isEqualTo("maria.rossi");
        assertThatThrownBy(()->Validation.password("too short")).isInstanceOf(ApiException.class);
    }
    @Test void A23_exactIrisAndNoWildcard() {
        assertThat(Validation.uris(List.of("https://example.org/root#A","https://example.org/root#a"),1,100)).hasSize(2);
        assertThatThrownBy(()->Validation.uris(List.of("https://example.org/a","https://example.org/a"),1,100)).isInstanceOf(ApiException.class);
        assertThatThrownBy(()->Validation.iri("relative/path")).isInstanceOf(ApiException.class);
        assertThatThrownBy(()->Validation.iri("https://example.org/\nroot")).isInstanceOf(ApiException.class);
    }
    @Test void A14_realSignatureAndDistinctTokenTypes() throws Exception {
        var access=tokens.issue(UUID.randomUUID(),UUID.randomUUID(),false);
        assertThat(tokens.verify(access.token(),false).setup()).isFalse();
        var setup=tokens.issue(UUID.randomUUID(),UUID.randomUUID(),true);
        assertThatThrownBy(()->tokens.verify(setup.token(),false)).isInstanceOf(ApiException.class);
        assertThat(tokens.verify(setup.token(),true).setup()).isTrue();
        String altered=access.token().substring(0,access.token().lastIndexOf('.')+1)+"invalid_signature";
        assertThatThrownBy(()->tokens.verify(altered,false)).isInstanceOf(ApiException.class);
        for(var key:com.nimbusds.jose.jwk.JWKSet.parse(tokens.jwks()).getKeys()) assertThat(key.isPrivate()).isFalse();
    }
    @ParameterizedTest @ValueSource(strings={"iss","aud","kid","typ","token_use","nbf","iat","exp","sid","sub","jti","alg"})
    void A15_rejectInvalidClaimsAndHeader(String field) throws Exception {
        var signed=SignedJWT.parse(tokens.issue(UUID.randomUUID(),UUID.randomUUID(),false).token());
        var claims=new JWTClaimsSet.Builder(signed.getJWTClaimsSet());
        String kid="test-key",type="at+jwt"; JWSAlgorithm alg=JWSAlgorithm.RS256;
        switch(field) {
            case "kid" -> kid="unknown";
            case "typ" -> type="JWT";
            case "alg" -> alg=JWSAlgorithm.RS512;
            case "exp" -> claims.expirationTime(new Date(0));
            case "iat" -> claims.issueTime(new Date(System.currentTimeMillis()+600000));
            case "nbf" -> claims.notBeforeTime(new Date(System.currentTimeMillis()+600000));
            default -> claims.claim(field,"wrong");
        }
        var forged=new SignedJWT(new JWSHeader.Builder(alg).keyID(kid).type(new JOSEObjectType(type)).build(),claims.build());
        forged.sign(new RSASSASigner((RSAKey)JWK.parseFromPEMEncodedObjects(Files.readString(TestKeys.PRIVATE))));
        assertThatThrownBy(()->tokens.verify(forged.serialize(),false)).isInstanceOf(ApiException.class);
    }
    @Test void A29_exactRoleMatrix() {
        for(Role role:Role.values()) {
            assertThat(role.allows("READ")).isTrue();
            assertThat(role.allows("WRITE")).isEqualTo(role!=Role.VIEWER);
            assertThat(role.allows("LOCK")).isEqualTo(role==Role.ADMINISTRATOR || role==Role.REVIEWER);
            assertThat(role.allows("ROOT_MANAGE")).isEqualTo(role==Role.ADMINISTRATOR);
            assertThat(role.allows("UNKNOWN")).isFalse();
        }
    }
}
