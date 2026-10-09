package it.cnr.ilc.lexoauth.common;

import it.cnr.ilc.lexoauth.security.Secrets;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

/** Signed keyset cursor. A cursor cannot be moved to another endpoint/user/filter set. */
@Component
public class CursorCodec {
    public record Position(Instant time,UUID id,Instant asOf,String queryHash) {}
    private final Secrets secrets;
    private final ObjectMapper json;
    public CursorCodec(Secrets secrets,ObjectMapper json) { this.secrets=secrets; this.json=json; }
    private String hash(String scope) { return HexFormat.of().formatHex(Secrets.hash(scope)); }
    public Position read(String raw,String scope) {
        if(raw==null) return new Position(null,null,Instant.now(),hash(scope));
        try {
            if(raw.length()>2048) throw new IllegalArgumentException();
            String[] parts=raw.split("\\.",-1);
            if(parts.length!=2 || !MessageDigest.isEqual(secrets.hmac("cursor",parts[0]),Base64.getUrlDecoder().decode(parts[1]))) throw new IllegalArgumentException();
            var p=json.readValue(Base64.getUrlDecoder().decode(parts[0]),Position.class);
            if(p.time()==null || p.id()==null || p.asOf()==null || p.asOf().isAfter(Instant.now().plusSeconds(30)) || !hash(scope).equals(p.queryHash())) throw new IllegalArgumentException();
            return p;
        } catch(Exception ex) { throw new ApiException(400,"INVALID_CURSOR"); }
    }
    public String next(Instant time,UUID id,Position prior) {
        String payload=Base64.getUrlEncoder().withoutPadding().encodeToString(json.writeValueAsBytes(new Position(time,id,prior.asOf(),prior.queryHash())));
        return payload+"."+Base64.getUrlEncoder().withoutPadding().encodeToString(secrets.hmac("cursor",payload));
    }
}
