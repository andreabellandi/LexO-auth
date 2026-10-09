package it.cnr.ilc.lexoauth.user;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.*;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/users")
public class UserController {
    public record Reset(@NotBlank String temporaryPassword) {}
    public record Grants(List<String> uris) {}
    private final UserService service;
    private final UserRepository users;
    private final JdbcTemplate db;
    public UserController(UserService service,UserRepository users,JdbcTemplate db) { this.service=service; this.users=users; this.db=db; }
    @PostMapping public ResponseEntity<UserView> create(@RequestAttribute("principal") LiveIdentity.Principal p,@Valid @RequestBody UserService.Create body,HttpServletRequest req) {
        var view=service.create(p,body,RequestIds.get(req));
        return ResponseEntity.created(java.net.URI.create("/api/v1/users/"+view.id())).eTag(Long.toString(view.version())).body(view);
    }
    @GetMapping public Map<String,Object> list(@RequestAttribute("principal") LiveIdentity.Principal p,
            @RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="20") int size) {
        LiveIdentity.admin(p); if(page<0 || size<1 || size>100 || page>1000000) throw new ApiException(400,"INVALID_REQUEST");
        var items=db.query("SELECT * FROM users ORDER BY username,id LIMIT ? OFFSET ?",User::map,size,(long)page*size).stream()
                .map(u->UserView.of(u,users.resources(u.id(),false))).toList();
        return Map.of("items",items,"page",page,"size",size,"total",db.queryForObject("SELECT count(*) FROM users",Long.class));
    }
    @GetMapping("/{id}") public ResponseEntity<UserView> get(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id) {
        LiveIdentity.admin(p); var view=service.view(id); return ResponseEntity.ok().eTag(Long.toString(view.version())).body(view);
    }
    @PatchMapping("/{id}") public ResponseEntity<UserView> patch(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,
            @RequestHeader("If-Match") String version,@RequestBody Map<String,Object> body,HttpServletRequest req) {
        if(!version.matches("\"[0-9]+\"")) throw new ApiException(400,"INVALID_REQUEST");
        UserView view=service.patch(p,id,Long.parseLong(version.substring(1,version.length()-1)),body,RequestIds.get(req));
        return ResponseEntity.ok().eTag(Long.toString(view.version())).body(view);
    }
    @DeleteMapping("/{id}") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,HttpServletRequest req) {
        service.delete(p,id,RequestIds.get(req));
    }
    @PostMapping("/{id}/password-reset") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void reset(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,@Valid @RequestBody Reset body,HttpServletRequest req) {
        service.reset(p,id,body.temporaryPassword(),RequestIds.get(req));
    }
    @GetMapping("/{id}/resources") public List<Map<String,Object>> resources(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id) {
        if(!p.user().id().equals(id)) LiveIdentity.admin(p);
        users.get(id,false);
        return db.queryForList("SELECT r.uri,r.kind,r.label,r.active FROM user_resources u JOIN resource_catalog r ON r.uri=u.resource_uri WHERE u.user_id=? ORDER BY r.uri",id);
    }
    @PostMapping("/{id}/resources") public Map<String,List<String>> grant(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,@RequestBody Grants body,HttpServletRequest req) {
        return service.grants(p,id,body.uris(),false,RequestIds.get(req));
    }
    @PostMapping("/{id}/resources/removals") public Map<String,List<String>> revoke(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,@RequestBody Grants body,HttpServletRequest req) {
        return service.grants(p,id,body.uris(),true,RequestIds.get(req));
    }
}
