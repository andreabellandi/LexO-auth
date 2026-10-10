package it.cnr.ilc.lexoauth.auth;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.config.AuthProperties;
import it.cnr.ilc.lexoauth.security.CsrfProtection;
import it.cnr.ilc.lexoauth.session.*;
import it.cnr.ilc.lexoauth.user.*;
import jakarta.servlet.http.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    public record Login(@NotBlank @Size(max=64) String username,@NotBlank @Size(max=256) String password) {}
    public record Change(@Size(max=256) String currentPassword,@NotBlank @Size(max=256) String newPassword) {}
    private final AuthService auth;
    private final CsrfProtection csrf;
    private final LiveIdentity identity;
    private final TokenCodec tokens;
    private final UserRepository users;
    private final AuthProperties properties;
    public AuthController(AuthService auth,CsrfProtection csrf,LiveIdentity identity,TokenCodec tokens,UserRepository users,AuthProperties properties) {
        this.auth=auth; this.csrf=csrf; this.identity=identity; this.tokens=tokens; this.users=users; this.properties=properties;
    }
    @GetMapping("/csrf") public Map<String,String> csrf(HttpServletRequest req,HttpServletResponse res) {
        return Map.of("csrfToken",csrf.issue(res,auth.refreshSession(CsrfProtection.cookie(req,"lexo_refresh"))));
    }
    @PostMapping("/login") public Map<String,Object> login(@Valid @RequestBody Login body,HttpServletRequest req,HttpServletResponse res) {
        csrf.verify(req,null);
        var result=auth.login(body.username(),body.password(),req.getRemoteAddr(),RequestIds.get(req));
        csrf.setCookie(res,"lexo_refresh","",true,0);
        return response(result,res);
    }
    @PostMapping("/refresh") public Map<String,Object> refresh(HttpServletRequest req,HttpServletResponse res) {
        String raw=CsrfProtection.cookie(req,"lexo_refresh"); UUID sid=auth.refreshSession(raw);
        csrf.verify(req,sid);
        return response(auth.refresh(raw,RequestIds.get(req),req.getRemoteAddr()),res);
    }
    private Map<String,Object> response(AuthService.LoginResult result,HttpServletResponse res) {
        if(result.passwordChangeToken()!=null) return Map.of("passwordChangeRequired",true,"passwordChangeToken",result.passwordChangeToken(),"expiresIn",300);
        csrf.setCookie(res,"lexo_refresh",result.refresh(),true,properties.refreshAbsoluteTtlSeconds());
        return Map.of("accessToken",result.accessToken(),"tokenType","Bearer","expiresIn",result.expiresIn(),"user",result.user(),
                "csrfToken",csrf.issue(res,result.sessionId()));
    }
    @GetMapping("/me") public UserView me(@RequestAttribute("principal") LiveIdentity.Principal principal) {
        return UserView.of(principal.user(),users.resources(principal.user().id(),true));
    }
    @PostMapping("/change-password") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void password(@RequestAttribute("principal") LiveIdentity.Principal principal,@Valid @RequestBody Change body,HttpServletRequest req,HttpServletResponse res) {
        auth.changePassword(principal,body.currentPassword(),body.newPassword(),RequestIds.get(req));
        csrf.setCookie(res,"lexo_refresh","",true,0);
    }
    @PostMapping("/logout-all") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void all(@RequestAttribute("principal") LiveIdentity.Principal principal,HttpServletRequest req,HttpServletResponse res) {
        auth.logoutAll(principal,RequestIds.get(req)); csrf.setCookie(res,"lexo_refresh","",true,0);
    }
    @PostMapping("/logout") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(HttpServletRequest req,HttpServletResponse res) {
        String raw=CsrfProtection.cookie(req,"lexo_refresh"); UUID cookieSid=auth.refreshSession(raw),bearerSid=null;
        if(raw!=null) csrf.verify(req,cookieSid);
        String bearer=req.getHeader("Authorization");
        if(bearer!=null && bearer.startsWith("Bearer ")) {
            try { bearerSid=auth.issuedSession(tokens.verify(bearer.substring(7),false)); }
            catch(ApiException ex) {
                if(cookieSid==null && !"TOKEN_EXPIRED".equals(ex.code())) throw ex;
            }
        }
        if(cookieSid!=null && bearerSid!=null && !cookieSid.equals(bearerSid)) throw new ApiException(400,"SESSION_MISMATCH");
        auth.logout(cookieSid==null?bearerSid:cookieSid,RequestIds.get(req));
        csrf.setCookie(res,"lexo_refresh","",true,0);
    }
}
