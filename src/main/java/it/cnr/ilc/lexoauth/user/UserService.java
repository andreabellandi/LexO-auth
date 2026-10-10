package it.cnr.ilc.lexoauth.user;

import it.cnr.ilc.lexoauth.audit.LocalAudit;
import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.session.*;
import jakarta.validation.constraints.*;
import jakarta.validation.Validator;
import java.util.*;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

@Service
public class UserService {
    public record Create(@NotBlank String username,@NotBlank String initialPassword,@NotNull Role role,
                         @Size(min=1,max=120) String displayName,@Email @Size(max=254) String email,List<String> resourceUris) {}
    private record Profile(@Size(min=1,max=120) String displayName,@Email @Size(max=254) String email) {}
    private final JdbcTemplate db;
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final Revocations revocations;
    private final LiveIdentity identity;
    private final LocalAudit audit;
    private final Validator validator;
    public UserService(JdbcTemplate db,UserRepository users,PasswordEncoder passwords,Revocations revocations,LiveIdentity identity,LocalAudit audit,Validator validator) {
        this.db=db; this.users=users; this.passwords=passwords; this.revocations=revocations; this.identity=identity; this.audit=audit;this.validator=validator;
    }
    private User actor(LiveIdentity.Principal principal) {
        var current=identity.current(principal.claims()); LiveIdentity.admin(current); return current.user();
    }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public UserView view(UUID id) { User u=users.get(id,false); return UserView.of(u,users.resources(id,false)); }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public UserView read(LiveIdentity.Principal principal,UUID id) { actor(principal); return view(id); }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Map<String,Object> list(LiveIdentity.Principal principal,int page,int size,String username,Role role,String state) {
        actor(principal);
        if(page<0 || size<1 || size>100 || page>1000000 || state!=null && !Set.of("ACTIVE","DISABLED","DELETED").contains(state))
            throw new ApiException(400,"INVALID_REQUEST");
        StringBuilder where=new StringBuilder(" WHERE 1=1"); List<Object> filters=new ArrayList<>();
        if(username!=null) { where.append(" AND username=?"); filters.add(Validation.username(username)); }
        if(role!=null) { where.append(" AND role=?"); filters.add(role.name()); }
        if(state!=null) { where.append(" AND state=?"); filters.add(state); }
        long total=db.queryForObject("SELECT count(*) FROM users"+where,Long.class,filters.toArray());
        List<Object> arguments=new ArrayList<>(filters);arguments.add(size);arguments.add((long)page*size);
        var items=db.query("SELECT * FROM users"+where+" ORDER BY username,id LIMIT ? OFFSET ?",User::map,arguments.toArray()).stream()
                .map(u->UserView.of(u,users.resources(u.id(),false))).toList();
        return Map.of("items",items,"page",page,"size",size,"total",total);
    }
    private void validateProfile(String display,String email) {
        if(display!=null && display.isBlank() || email!=null && email.isBlank()
                || !validator.validate(new Profile(display,email)).isEmpty()) throw new ApiException(400,"INVALID_REQUEST");
    }
    @Transactional public UserView create(LiveIdentity.Principal principal,Create body,String requestId) {
        users.lockAdmins(); User actor=actor(principal);
        return insert(actor,principal.claims().sid(),body,requestId);
    }
    UserView insert(User actor,UUID sid,Create body,String requestId) {
        String name=Validation.username(body.username()); Validation.password(body.initialPassword());
        validateProfile(body.displayName(),body.email());
        List<String> uris=Validation.uris(body.resourceUris()==null?List.of():body.resourceUris(),0,100);
        if(body.role()==Role.ADMINISTRATOR && !uris.isEmpty()) throw new ApiException(422,"INVALID_RESOURCE_SET");
        validateRoots(uris);
        UUID id=UUID.randomUUID();
        try {
            db.update("INSERT INTO users(id,username,password_hash,role,state,display_name,email,created_by) VALUES(?,?,?,?,'ACTIVE',?,?,?)",
                    id,name,passwords.encode(body.initialPassword()),body.role().name(),body.displayName(),body.email(),actor==null?null:actor.id());
        } catch(DuplicateKeyException ex) { throw new ApiException(409,"USERNAME_ALREADY_EXISTS"); }
        User created=users.get(id,false); UUID assignedBy=actor==null?id:actor.id();
        for(String uri:uris) {
            db.update("INSERT INTO user_resources(user_id,resource_uri,assigned_by) VALUES(?,?,?)",id,uri,assignedBy);
            audit.record(actor,sid,"RESOURCE_GRANTED",id,requestId,Map.of("resourceUri",uri));
        }
        audit.record(actor==null?created:actor,sid,"USER_CREATED",id,requestId,Map.of("role",body.role().name(),"bootstrap",actor==null));
        return view(id);
    }
    void validateRoots(List<String> uris) {
        for(String uri:uris) {
            var rows=db.queryForList("SELECT active FROM resource_catalog WHERE uri=? FOR SHARE",Boolean.class,uri);
            if(rows.isEmpty()) throw new ApiException(404,"RESOURCE_NOT_REGISTERED");
            if(!rows.getFirst()) throw new ApiException(404,"RESOURCE_INACTIVE");
        }
    }
    private void guardLastAdmin(User target,Role role,String state) {
        if(target.role()==Role.ADMINISTRATOR && "ACTIVE".equals(target.state()) && (role!=Role.ADMINISTRATOR || !"ACTIVE".equals(state))
                && db.queryForObject("SELECT count(*) FROM users WHERE role='ADMINISTRATOR' AND state='ACTIVE'",Long.class)<=1)
            throw new ApiException(409,"LAST_ACTIVE_ADMIN");
    }
    private static String text(Map<String,Object> patch,String key,String fallback,boolean nullable,int max) {
        if(!patch.containsKey(key)) return fallback;
        Object v=patch.get(key);
        if(v==null && nullable) return null;
        if(!(v instanceof String s) || s.isBlank() || s.length()>max) throw new ApiException(400,"INVALID_REQUEST");
        return (String)v;
    }
    @Transactional public UserView patch(LiveIdentity.Principal principal,UUID id,long version,Map<String,Object> patch,String requestId) {
        if(patch.isEmpty() || !Set.of("username","displayName","email","role","state").containsAll(patch.keySet())) throw new ApiException(400,"INVALID_REQUEST");
        users.lockAdmins(); User actor=actor(principal),u=users.get(id,true);
        if("DELETED".equals(u.state())) throw new ApiException(404,"USER_NOT_FOUND");
        if(u.version()!=version) throw new ApiException(409,"USER_VERSION_CONFLICT");
        String name=Validation.username(text(patch,"username",u.username(),false,64));
        String display=text(patch,"displayName",u.displayName(),true,120),email=text(patch,"email",u.email(),true,254);
        // Existing values accepted by older releases must not block role/state changes.
        validateProfile(patch.containsKey("displayName")?display:null,patch.containsKey("email")?email:null);
        Role role;
        try { role=Role.valueOf(text(patch,"role",u.role().name(),false,20)); } catch(IllegalArgumentException ex) { throw new ApiException(400,"INVALID_REQUEST"); }
        String state=text(patch,"state",u.state(),false,12);
        if(!Set.of("ACTIVE","DISABLED").contains(state)) throw new ApiException(400,"INVALID_REQUEST");
        guardLastAdmin(u,role,state);
        boolean authz=role!=u.role() || !state.equals(u.state());
        if(role==Role.ADMINISTRATOR && u.role()!=role) {
            List<String> removed=users.resources(id,false);
            db.update("DELETE FROM user_resources WHERE user_id=?",id);
            for(String uri:removed) audit.record(actor,principal.claims().sid(),"RESOURCE_REVOKED",id,requestId,Map.of("resourceUri",uri));
        }
        try {
            db.update("UPDATE users SET username=?,display_name=?,email=?,role=?,state=?,row_version=row_version+1,authz_version=authz_version+?,updated_at=now() WHERE id=?",
                    name,display,email,role.name(),state,authz?1:0,id);
        } catch(DuplicateKeyException ex) { throw new ApiException(409,"USERNAME_ALREADY_EXISTS"); }
        if("DISABLED".equals(state)) revocations.all(id,"account_disabled");
        Map<String,Object> before=new TreeMap<>(),after=new TreeMap<>();
        for(String field:patch.keySet()) {
            switch(field) {
                case "username" -> { before.put(field,u.username());after.put(field,name); }
                case "displayName" -> { before.put(field,u.displayName());after.put(field,display); }
                case "email" -> { before.put(field,u.email());after.put(field,email); }
                case "role" -> { before.put(field,u.role().name());after.put(field,role.name()); }
                case "state" -> { before.put(field,u.state());after.put(field,state); }
            }
        }
        audit.record(actor,principal.claims().sid(),"USER_UPDATED",id,requestId,Map.of("fields",patch.keySet().stream().sorted().toList()),Map.of("before",before,"after",after));
        if(role!=u.role()) audit.record(actor,principal.claims().sid(),"ROLE_CHANGED",id,requestId,Map.of("before",u.role().name(),"after",role.name()));
        if("DISABLED".equals(state) && !state.equals(u.state())) audit.record(actor,principal.claims().sid(),"USER_DISABLED",id,requestId,Map.of());
        return view(id);
    }
    @Transactional public void delete(LiveIdentity.Principal principal,UUID id,String requestId) {
        users.lockAdmins(); User actor=actor(principal),u=users.get(id,true);
        if(actor.id().equals(id)) throw new ApiException(403,"FORBIDDEN");
        if("DELETED".equals(u.state())) return;
        guardLastAdmin(u,u.role(),"DELETED");
        db.update("UPDATE users SET state='DELETED',deleted_at=now(),updated_at=now(),authz_version=authz_version+1,row_version=row_version+1 WHERE id=?",id);
        revocations.all(id,"account_deleted");
        audit.record(actor,principal.claims().sid(),"USER_DELETED",id,requestId,Map.of());
    }
    @Transactional public void reset(LiveIdentity.Principal principal,UUID id,String password,String requestId) {
        Validation.password(password); users.lockAdmins(); User actor=actor(principal),u=users.get(id,true);
        if("DELETED".equals(u.state())) throw new ApiException(404,"USER_NOT_FOUND");
        db.update("UPDATE users SET password_hash=?,must_change_password=true,updated_at=now(),row_version=row_version+1 WHERE id=?",passwords.encode(password),id);
        revocations.all(id,"password_reset");
        audit.record(actor,principal.claims().sid(),"PASSWORD_RESET",id,requestId,Map.of());
    }
    @Transactional public Map<String,List<String>> grants(LiveIdentity.Principal principal,UUID id,List<String> requested,boolean remove,String requestId) {
        List<String> uris=Validation.uris(requested,1,100); users.lockAdmins(); User actor=actor(principal),u=users.get(id,true);
        if(u.role()==Role.ADMINISTRATOR) throw new ApiException(422,"INVALID_RESOURCE_SET");
        if("DELETED".equals(u.state())) throw new ApiException(404,"USER_NOT_FOUND");
        if(!remove) validateRoots(uris);
        List<String> changed=new ArrayList<>(),unchanged=new ArrayList<>();
        for(String uri:uris) {
            int count=remove?db.update("DELETE FROM user_resources WHERE user_id=? AND resource_uri=?",id,uri)
                    :db.update("INSERT INTO user_resources(user_id,resource_uri,assigned_by) VALUES(?,?,?) ON CONFLICT DO NOTHING",id,uri,actor.id());
            if(count==0) unchanged.add(uri);
            else { changed.add(uri); audit.record(actor,principal.claims().sid(),remove?"RESOURCE_REVOKED":"RESOURCE_GRANTED",id,requestId,Map.of("resourceUri",uri)); }
        }
        if(!changed.isEmpty()) db.update("UPDATE users SET authz_version=authz_version+1,row_version=row_version+1,updated_at=now() WHERE id=?",id);
        return Map.of(remove?"removed":"added",changed,remove?"notAssigned":"alreadyAssigned",unchanged);
    }
}
