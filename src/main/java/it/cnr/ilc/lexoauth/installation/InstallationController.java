package it.cnr.ilc.lexoauth.installation;

import it.cnr.ilc.lexoauth.common.RequestIds;
import it.cnr.ilc.lexoauth.security.*;
import it.cnr.ilc.lexoauth.user.UserView;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth/installation")
public class InstallationController {
    public record Create(@NotBlank @Size(max=64) String username,@NotBlank @Size(max=256) String password) {}
    private final InstallationService installation;
    private final CsrfProtection csrf;
    private final PersistentLimits limits;
    public InstallationController(InstallationService installation,CsrfProtection csrf,PersistentLimits limits) {
        this.installation=installation;this.csrf=csrf;this.limits=limits;
    }
    @GetMapping("/status") public Map<String,Boolean> status() { return Map.of("installationRequired",installation.required()); }
    @PostMapping("/administrator") public ResponseEntity<UserView> create(@Valid @RequestBody Create body,
            @RequestHeader(value="X-LexO-Installation-Token",required=false) String code,HttpServletRequest request) {
        csrf.verify(request,null);
        limits.consume("installation",null,request.getRemoteAddr(),null,RequestIds.get(request));
        var created=installation.create(code,body.username(),body.password(),RequestIds.get(request));
        return ResponseEntity.created(java.net.URI.create("/api/v1/users/"+created.id())).eTag(Long.toString(created.version())).body(created);
    }
}
