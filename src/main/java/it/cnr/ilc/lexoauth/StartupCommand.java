package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.common.Validation;

/** Parse before starting Spring or connecting to PostgreSQL. Never echoes arguments. */
public record StartupCommand(Mode mode,String username) {
    public enum Mode { SERVER, CREATE_ADMIN, RENEW_INSTALLATION_CODE }
    public static StartupCommand parse(String... args) {
        Mode mode=Mode.SERVER;boolean selected=false;String username=null;
        for(int i=0;i<args.length;i++) {
            String value=args[i];
            if(value.equals("--username") || value.startsWith("--username=")) {
                if(mode!=Mode.CREATE_ADMIN || username!=null) throw invalid();
                if(value.equals("--username")) {
                    if(i+1>=args.length || args[i+1].startsWith("--")) throw invalid();
                    username=args[++i];
                } else username=value.substring("--username=".length());
                username=Validation.username(username);
            } else if(value.startsWith("--")) {
                // Spring Boot deployment properties use --name=value (and flags like --debug).
                if(value.equals("--password") || value.startsWith("--password=")) throw invalid();
            } else {
                if(selected) throw invalid();
                mode=switch(value) {
                    case "create-admin" -> Mode.CREATE_ADMIN;
                    case "renew-installation-code" -> Mode.RENEW_INSTALLATION_CODE;
                    default -> throw invalid();
                };
                selected=true;
            }
        }
        if(mode==Mode.CREATE_ADMIN && username==null) throw invalid();
        return new StartupCommand(mode,username);
    }
    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Usage: [Spring --name=value options] [create-admin --username <name> | renew-installation-code]; password from console or stdin only");
    }
}
