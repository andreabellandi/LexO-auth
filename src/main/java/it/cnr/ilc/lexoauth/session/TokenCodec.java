package it.cnr.ilc.lexoauth.session;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.config.AuthProperties;
import java.nio.file.Files;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Component;

@Component
public class TokenCodec {
    public record Claims(UUID userId,UUID sid,UUID jti,Instant expiresAt,boolean setup) {}
    public record Issued(String token,UUID jti,Instant issuedAt,Instant expiresAt) {}
    private final AuthProperties properties;
    private final RSAKey active;
    private final Map<String,RSAKey> keys=new HashMap<>();
    public TokenCodec(AuthProperties properties) throws Exception {
        this.properties=properties;
        var parsed=JWK.parseFromPEMEncodedObjects(Files.readString(properties.privateKeyFile()));
        if(!(parsed instanceof RSAKey rsa) || !rsa.isPrivate() || rsa.size()<3072)
            throw new IllegalStateException("A persistent RSA private key of at least 3072 bits is required");
        active=new RSAKey.Builder(rsa).keyID(properties.activeKid()).algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).build();
        keys.put(active.getKeyID(),active.toPublicJWK());
        for(var path:properties.previousPublicKeyFiles()) {
            // Previous public keys are JWK JSON including their original kid.
            RSAKey old=RSAKey.parse(Files.readString(path));
            if(old.isPrivate() || old.size()<3072 || old.getKeyID()==null || old.getKeyID().isBlank()
                    || keys.containsKey(old.getKeyID())
                    || (old.getAlgorithm()!=null && !JWSAlgorithm.RS256.equals(old.getAlgorithm()))
                    || (old.getKeyUse()!=null && !KeyUse.SIGNATURE.equals(old.getKeyUse()))
                    || (old.getKeyOperations()!=null && !old.getKeyOperations().equals(Set.of(KeyOperation.VERIFY))))
                throw new IllegalStateException("Invalid previous public JWK");
            // Publish only local RSA verification material, not certificate URLs or
            // unrelated metadata from an imported public JWK.
            keys.put(old.getKeyID(),new RSAKey.Builder(old.toRSAPublicKey()).keyID(old.getKeyID())
                    .algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).build());
        }
        var issuer=java.net.URI.create(properties.issuer());
        if(!issuer.isAbsolute() || issuer.getHost()==null || properties.issuer().contains("<")
                || properties.audience().contains("<") || properties.activeKid().contains("<"))
            throw new IllegalStateException("Invalid token configuration");
        if(properties.cookieSecure() && !"https".equals(issuer.getScheme()))
            throw new IllegalStateException("Secure deployment requires an HTTPS issuer");
        for(String origin:properties.allowedOrigins()) {
            var uri=java.net.URI.create(origin);
            if(uri.getHost()==null || origin.contains("*") || origin.contains("<")
                    || uri.getRawQuery()!=null || uri.getRawFragment()!=null
                    || (uri.getRawPath()!=null && !uri.getRawPath().isEmpty())
                    || (properties.cookieSecure() && !"https".equals(uri.getScheme())))
                throw new IllegalStateException("Invalid allowed origin");
        }
    }
    public Map<String,Object> jwks() { return new JWKSet(new ArrayList<>(keys.values())).toJSONObject(); }
    public Issued issue(UUID userId,UUID sid,boolean setup) {
        Instant now=Instant.now(); Instant expires=now.plusSeconds(setup?300:properties.accessTtlSeconds());
        UUID jti=UUID.randomUUID();
        var claims=new JWTClaimsSet.Builder().issuer(properties.issuer()).subject(userId.toString())
                .audience(setup?"lexo-auth":properties.audience()).issueTime(Date.from(now)).notBeforeTime(Date.from(now))
                .expirationTime(Date.from(expires)).jwtID(jti.toString()).claim("sid",sid.toString())
                .claim("token_use",setup?"password_change":"access").build();
        var jwt=new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType(setup?"pwd+jwt":"at+jwt"))
                .keyID(active.getKeyID()).build(),claims);
        try { jwt.sign(new RSASSASigner(active)); return new Issued(jwt.serialize(),jti,now,expires); }
        catch(JOSEException ex) { throw new IllegalStateException(ex); }
    }
    public Claims verify(String raw,boolean allowSetup) {
        try {
            if(raw==null || raw.length()>8192) throw new IllegalArgumentException();
            var jwt=SignedJWT.parse(raw); var header=jwt.getHeader(); var key=keys.get(header.getKeyID());
            if(!JWSAlgorithm.RS256.equals(header.getAlgorithm()) || key==null || header.getJWKURL()!=null
                    || header.getX509CertURL()!=null || header.getJWK()!=null || (header.getCriticalParams()!=null && !header.getCriticalParams().isEmpty())
                    || !jwt.verify(new RSASSAVerifier(key))) throw new IllegalArgumentException();
            var c=jwt.getJWTClaimsSet(); boolean setup="password_change".equals(c.getStringClaim("token_use"));
            if(setup && !allowSetup) throw new IllegalArgumentException();
            if(!properties.issuer().equals(c.getIssuer()) || !List.of(setup?"lexo-auth":properties.audience()).equals(c.getAudience())
                    || !new JOSEObjectType(setup?"pwd+jwt":"at+jwt").equals(header.getType())
                    || !(setup?"password_change":"access").equals(c.getStringClaim("token_use"))) throw new IllegalArgumentException();
            Instant now=Instant.now();
            if(c.getExpirationTime()==null || c.getNotBeforeTime()==null || c.getIssueTime()==null) throw new IllegalArgumentException();
            Instant exp=c.getExpirationTime().toInstant(),iat=c.getIssueTime().toInstant(),nbf=c.getNotBeforeTime().toInstant();
            if(!exp.isAfter(now.minusSeconds(30))) throw new ApiException(401,"TOKEN_EXPIRED");
            if(iat.isAfter(now.plusSeconds(30)) || nbf.isAfter(now.plusSeconds(30)) || !exp.isAfter(iat)
                    || exp.isAfter(iat.plusSeconds(setup?300:properties.accessTtlSeconds()))) throw new IllegalArgumentException();
            return new Claims(UUID.fromString(c.getSubject()),UUID.fromString(c.getStringClaim("sid")),UUID.fromString(c.getJWTID()),exp,setup);
        } catch(ApiException ex) { throw ex; }
        catch(Exception ex) { throw new ApiException(401,"INVALID_TOKEN"); }
    }
}
