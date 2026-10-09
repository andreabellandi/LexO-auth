package it.cnr.ilc.lexoauth.security;

import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.config.AuthProperties;
import jakarta.servlet.http.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

@Component
public class CsrfProtection {
    private final Secrets secrets;
    private final AuthProperties properties;
    public CsrfProtection(Secrets secrets,AuthProperties properties) { this.secrets=secrets; this.properties=properties; }
    public static String cookie(HttpServletRequest request,String name) {
        if(request.getCookies()==null) return null;
        return Arrays.stream(request.getCookies()).filter(c->name.equals(c.getName())).map(Cookie::getValue).findFirst().orElse(null);
    }
    public void setCookie(HttpServletResponse response,String name,String value,boolean httpOnly,long maxAge) {
        response.addHeader("Set-Cookie",ResponseCookie.from(name,value).httpOnly(httpOnly).secure(properties.cookieSecure())
                .sameSite("Lax").path("/api/v1/auth").maxAge(maxAge).build().toString());
    }
    public String issue(HttpServletResponse response,UUID sid) {
        String payload=(sid==null?"anonymous":sid.toString())+":"+Secrets.randomToken()+":"+Instant.now().plusSeconds(3600).getEpochSecond();
        String encoded=Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        String token=encoded+"."+Base64.getUrlEncoder().withoutPadding().encodeToString(secrets.hmac("csrf",encoded));
        setCookie(response,"XSRF-TOKEN",token,false,3600); return token;
    }
    public void verify(HttpServletRequest request,UUID sid) {
        String origin=request.getHeader("Origin");
        if(origin==null) {
            String referer=request.getHeader("Referer");
            if(referer!=null) try { var uri=java.net.URI.create(referer); origin=uri.getScheme()+"://"+uri.getRawAuthority(); } catch(Exception ignored) { }
        }
        String fetch=request.getHeader("Sec-Fetch-Site");
        if(!properties.allowedOrigins().contains(origin) || (fetch!=null && !Set.of("same-origin","same-site","none").contains(fetch)))
            throw new ApiException(403,"CSRF_INVALID");
        try {
            String header=request.getHeader("X-CSRF-Token"),cookie=cookie(request,"XSRF-TOKEN");
            if(header==null || cookie==null || header.length()>1024 || !MessageDigest.isEqual(header.getBytes(StandardCharsets.UTF_8),cookie.getBytes(StandardCharsets.UTF_8))) throw new IllegalArgumentException();
            String[] parts=header.split("\\.",-1);
            if(parts.length!=2 || !MessageDigest.isEqual(secrets.hmac("csrf",parts[0]),Base64.getUrlDecoder().decode(parts[1]))) throw new IllegalArgumentException();
            String[] payload=new String(Base64.getUrlDecoder().decode(parts[0]),StandardCharsets.UTF_8).split(":",-1);
            if(payload.length!=3 || !(sid==null?"anonymous":sid.toString()).equals(payload[0]) || payload[1].length()<32
                    || Long.parseLong(payload[2])<=Instant.now().getEpochSecond()) throw new IllegalArgumentException();
        } catch(Exception ex) { throw new ApiException(403,"CSRF_INVALID"); }
    }
}
