package it.cnr.ilc.lexoauth;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import java.nio.file.Files;
import java.util.Date;

/** Signed test envelopes retain the registered identifiers unless the case changes them. */
final class JwtRejectionTokens {
    static String mutate(String valid,String scenario) throws Exception {
        var source=SignedJWT.parse(valid);
        var claims=new JWTClaimsSet.Builder(source.getJWTClaimsSet());
        var header=new JWSHeader.Builder(source.getHeader());
        if(scenario.startsWith("missing-")) {
            String field=scenario.substring(8);
            switch(field) {
                case "kid" -> header.keyID(null);
                case "typ" -> header.type(null);
                default -> claims.claim(field,null);
            }
        } else switch(scenario) {
            case "wrong-iss" -> claims.issuer("https://untrusted.invalid");
            case "wrong-aud" -> claims.audience("untrusted-audience");
            case "wrong-kid" -> header.keyID("untrusted-key");
            case "wrong-typ" -> header.type(new JOSEObjectType("JWT"));
            case "wrong-use" -> claims.claim("token_use","untrusted-use");
            case "future-nbf" -> claims.notBeforeTime(new Date(System.currentTimeMillis()+600000));
            case "future-iat" -> claims.issueTime(new Date(System.currentTimeMillis()+600000));
            case "expired" -> claims.expirationTime(new Date(0));
            case "excessive-ttl" -> claims.expirationTime(new Date(source.getJWTClaimsSet().getIssueTime().getTime()+901000));
            case "invalid-sub" -> claims.subject("invalid-user-identifier");
            case "invalid-sid" -> claims.claim("sid","invalid-session-identifier");
            case "invalid-jti" -> claims.jwtID("invalid-token-identifier");
            case "unregistered-jti" -> claims.jwtID(java.util.UUID.randomUUID().toString());
            case "jku" -> header.jwkURL(java.net.URI.create("https://untrusted.invalid/jwks"));
            case "x5u" -> header.x509CertURL(java.net.URI.create("https://untrusted.invalid/cert"));
            default -> throw new IllegalArgumentException("Unknown rejection fixture");
        }
        var jwt=new SignedJWT(header.build(),claims.build());
        jwt.sign(new RSASSASigner((RSAKey)JWK.parseFromPEMEncodedObjects(Files.readString(TestKeys.PRIVATE))));
        return jwt.serialize();
    }
}
