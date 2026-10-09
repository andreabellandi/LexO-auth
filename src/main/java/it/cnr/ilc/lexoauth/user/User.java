package it.cnr.ilc.lexoauth.user;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/** Internal persistence value. Never serialize this object to HTTP. */
public record User(UUID id,String username,String passwordHash,Role role,String state,
                   String displayName,String email,boolean mustChangePassword,long authzVersion,long version) {
    public static User map(ResultSet rs,int row) throws SQLException {
        return new User(rs.getObject("id",UUID.class),rs.getString("username"),rs.getString("password_hash"),
                Role.valueOf(rs.getString("role")),rs.getString("state"),rs.getString("display_name"),
                rs.getString("email"),rs.getBoolean("must_change_password"),rs.getLong("authz_version"),rs.getLong("row_version"));
    }
}
