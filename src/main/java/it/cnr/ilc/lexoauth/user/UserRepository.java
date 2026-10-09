package it.cnr.ilc.lexoauth.user;

import it.cnr.ilc.lexoauth.common.ApiException;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {
    private final JdbcTemplate db;
    public UserRepository(JdbcTemplate db) { this.db=db; }
    public Optional<User> byUsername(String name) {
        return db.query("SELECT * FROM users WHERE username=?",User::map,name).stream().findFirst();
    }
    public User get(UUID id,boolean lock) {
        return db.query("SELECT * FROM users WHERE id=?"+(lock?" FOR UPDATE":""),User::map,id).stream()
                .findFirst().orElseThrow(()->new ApiException(404,"USER_NOT_FOUND"));
    }
    public List<String> resources(UUID id,boolean activeOnly) {
        return db.queryForList("SELECT u.resource_uri FROM user_resources u JOIN resource_catalog r ON r.uri=u.resource_uri "
                + "WHERE u.user_id=?"+(activeOnly?" AND r.active":"")+" ORDER BY u.resource_uri",String.class,id);
    }
    public void lockAdmins() { db.execute("SELECT pg_advisory_xact_lock(76001001)"); }
}
