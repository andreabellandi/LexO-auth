package it.cnr.ilc.lexoauth.config;

import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

@Component
public class DeploymentValidation {
    public DeploymentValidation(AuthProperties properties,Environment env,DatabaseProperties database) {
        database.validateJdbcUrl(env.getProperty("spring.datasource.url",""));
        boolean development=env.acceptsProfiles(Profiles.of("dev","test"));
        boolean production=env.acceptsProfiles(Profiles.of("prod"));
        if((!development || production) && !properties.cookieSecure())
            throw new IllegalStateException("Insecure cookies are allowed only in dev/test, never in prod");
        if(production && development) throw new IllegalStateException("Production and dev/test profiles cannot be combined");
        String password=env.getProperty("spring.datasource.password","");
        if(password.contains("<") || (!development && password.isBlank()))
            throw new IllegalStateException("Database credentials must come from a configured secret");
    }
}
