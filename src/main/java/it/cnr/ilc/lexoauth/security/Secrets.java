package it.cnr.ilc.lexoauth.security;

import it.cnr.ilc.lexoauth.config.AuthProperties;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

@Component
public class Secrets {
    private final byte[] serviceKey;
    private final byte[] previousServiceKey;
    private final byte[] stateKey;
    public Secrets(AuthProperties properties,it.cnr.ilc.lexoauth.config.SecurityProperties security) throws java.io.IOException {
        serviceKey=read(properties.serviceKeyFile());
        previousServiceKey=properties.previousServiceKeyFile()==null?null:read(properties.previousServiceKeyFile());
        stateKey=read(security.stateKeyFile());
        if(MessageDigest.isEqual(serviceKey,stateKey) || (previousServiceKey!=null && MessageDigest.isEqual(previousServiceKey,stateKey)))
            throw new IllegalStateException("State HMAC secret must be independent of the service secret");
    }
    private static byte[] read(java.nio.file.Path path) throws java.io.IOException {
        byte[] bytes=Base64.getDecoder().decode(Files.readString(path).strip());
        if(bytes.length<32) throw new IllegalStateException("Service secret must contain at least 256 bits");
        return bytes;
    }
    public boolean validServiceKey(String presented) {
        try {
            byte[] decoded=Base64.getDecoder().decode(presented==null?"":presented);
            boolean active=MessageDigest.isEqual(serviceKey,decoded);
            boolean previous=previousServiceKey!=null && MessageDigest.isEqual(previousServiceKey,decoded);
            return active | previous;
        } catch(IllegalArgumentException ex) { return false; }
    }
    public byte[] hmac(String context,String value) {
        try {
            Mac mac=Mac.getInstance("HmacSHA256"); mac.init(new SecretKeySpec(stateKey,"HmacSHA256"));
            return mac.doFinal((context+"\0"+value).getBytes(StandardCharsets.UTF_8));
        } catch(GeneralSecurityException ex) { throw new IllegalStateException(ex); }
    }
    public String pseudonym(String context,String value) { return HexFormat.of().formatHex(hmac(context,value)); }
    public static String randomToken() {
        byte[] bytes=new byte[32]; new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
    public static byte[] hash(String token) {
        try { return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)); }
        catch(GeneralSecurityException ex) { throw new IllegalStateException(ex); }
    }
}
