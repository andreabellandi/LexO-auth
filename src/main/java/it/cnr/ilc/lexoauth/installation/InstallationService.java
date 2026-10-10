package it.cnr.ilc.lexoauth.installation;

import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.config.InstallationProperties;
import it.cnr.ilc.lexoauth.security.Secrets;
import it.cnr.ilc.lexoauth.user.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.*;

@Service
public class InstallationService {
    private final JdbcTemplate db;
    private final UserRepository users;
    private final BootstrapAdmin bootstrap;
    private final InstallationProperties settings;
    public InstallationService(JdbcTemplate db,UserRepository users,BootstrapAdmin bootstrap,InstallationProperties settings) {
        this.db=db;this.users=users;this.bootstrap=bootstrap;this.settings=settings;
    }
    public boolean required() {
        return settings.enabled() && Boolean.TRUE.equals(db.queryForObject("SELECT completed_at IS NULL "
                + "AND NOT EXISTS(SELECT 1 FROM users WHERE role='ADMINISTRATOR') FROM installation_state WHERE id",Boolean.class));
    }
    @Transactional public boolean initialize(boolean renew) {
        if(!settings.enabled()) return false;
        users.lockAdmins();var state=db.queryForMap("SELECT * FROM installation_state WHERE id FOR UPDATE");
        if(state.get("completed_at")!=null) return false;
        var existing=db.queryForList("SELECT id FROM users WHERE role='ADMINISTRATOR' ORDER BY created_at,id LIMIT 1",UUID.class);
        if(!existing.isEmpty()) {
            db.update("UPDATE installation_state SET completed_at=now(),administrator_id=?,token_hash=NULL,token_expires_at=NULL WHERE id",existing.getFirst());return false;
        }
        String old=readFile();
        boolean unexpired=state.get("token_expires_at")!=null && db.queryForObject("SELECT token_expires_at>clock_timestamp() FROM installation_state WHERE id",Boolean.class);
        if(!renew && unexpired && old!=null && MessageDigest.isEqual(Secrets.hash(old),(byte[])state.get("token_hash"))) return false;
        String code=Secrets.randomToken();writeFile(code);
        db.update("UPDATE installation_state SET token_hash=?,token_expires_at=clock_timestamp()+(? * interval '1 second') WHERE id",Secrets.hash(code),settings.tokenTtlSeconds());
        return true;
    }
    @Transactional public UserView create(String code,String username,String password,String requestId) {
        users.lockAdmins();var state=db.queryForMap("SELECT * FROM installation_state WHERE id FOR UPDATE");
        if(!settings.enabled() || state.get("completed_at")!=null || !required()) throw new ApiException(409,"INSTALLATION_COMPLETED");
        byte[] presented=Secrets.hash(code!=null && code.matches("[A-Za-z0-9_-]{43}")?code:"");
        byte[] expected=state.get("token_hash") instanceof byte[] value?value:new byte[32];
        boolean valid=MessageDigest.isEqual(presented,expected);
        if(!valid || !Boolean.TRUE.equals(db.queryForObject("SELECT token_expires_at>clock_timestamp() FROM installation_state WHERE id",Boolean.class)))
            throw new ApiException(401,"INSTALLATION_TOKEN_INVALID");
        var created=bootstrap.createInitial(username,password,requestId).orElseThrow(()->new ApiException(409,"INSTALLATION_COMPLETED"));
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override public void afterCommit() {
                try { if(code.equals(readFile())) Files.deleteIfExists(settings.tokenFile()); }
                catch(RuntimeException | java.io.IOException ex) {
                    org.slf4j.LoggerFactory.getLogger(InstallationService.class).warn("Consumed installation code file could not be removed; installation remains closed");
                }
            }
        });
        return created;
    }
    private String readFile() {
        Path file=settings.tokenFile();
        if(!Files.exists(file,LinkOption.NOFOLLOW_LINKS)) return null;
        try {
            if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)
                    || !PosixFilePermissions.fromString("rw-------").containsAll(Files.getPosixFilePermissions(file,LinkOption.NOFOLLOW_LINKS)))
                throw new java.io.IOException();
            String code=Files.readString(file).strip();
            if(!code.matches("[A-Za-z0-9_-]{43}")) throw new java.io.IOException();return code;
        } catch(java.io.IOException | UnsupportedOperationException ex) { throw new IllegalStateException("Installation code file must be a private regular file (0600)"); }
    }
    private void writeFile(String code) {
        Path file=settings.tokenFile().toAbsolutePath(),temporary=null;
        try {
            Files.createDirectories(file.getParent(),PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            temporary=Files.createTempFile(file.getParent(),".installation-",".tmp",PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.writeString(temporary,code+"\n");Files.move(temporary,file,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        } catch(java.io.IOException | UnsupportedOperationException ex) { throw new IllegalStateException("Cannot write the private installation code file"); }
        finally { if(temporary!=null) try {Files.deleteIfExists(temporary);}catch(java.io.IOException ignored) {} }
    }
}
