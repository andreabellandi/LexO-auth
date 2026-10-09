package it.cnr.ilc.lexoauth.session;

import it.cnr.ilc.lexoauth.common.RequestIds;
import jakarta.servlet.http.HttpServletRequest;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/users")
public class SessionController {
    private final SessionAdministration sessions;
    public SessionController(SessionAdministration sessions) { this.sessions=sessions; }
    @GetMapping("/{id}/sessions") public Map<String,Object> list(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,
            @RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="20") int size) { return sessions.list(p,id,page,size); }
    @PostMapping("/{id}/sessions/revoke") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,
                       @RequestBody SessionAdministration.Revoke body,HttpServletRequest req) { sessions.revoke(p,id,body,RequestIds.get(req)); }
}
