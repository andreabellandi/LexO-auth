package it.cnr.ilc.lexoauth.presence;

import it.cnr.ilc.lexoauth.session.LiveIdentity;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/presence")
public class PresenceController {
    private final PresenceService presence;
    public PresenceController(PresenceService presence) { this.presence=presence; }
    @PostMapping("/heartbeat") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void heartbeat(@RequestAttribute("principal") LiveIdentity.Principal p) {
        presence.heartbeat(p);
    }
    @PostMapping("/activity") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void activity(@RequestAttribute("principal") LiveIdentity.Principal p) {
        presence.activity(p);
    }
    @GetMapping("/online") public PresenceService.Snapshot online() {
        return presence.online();
    }
}
