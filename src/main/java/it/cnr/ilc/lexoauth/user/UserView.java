package it.cnr.ilc.lexoauth.user;

import java.util.List;
import java.util.UUID;

public record UserView(UUID id,String username,String displayName,String email,Role role,String state,
                       boolean mustChangePassword,boolean globalAccess,List<String> resourceUris,
                       long version,long authzVersion) {
    public static UserView of(User user,List<String> uris) {
        return new UserView(user.id(),user.username(),user.displayName(),user.email(),user.role(),user.state(),
                user.mustChangePassword(),user.role()==Role.ADMINISTRATOR,uris,user.version(),user.authzVersion());
    }
}
