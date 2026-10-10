package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.AuthProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication(exclude=org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration.class)
@EnableConfigurationProperties({AuthProperties.class,it.cnr.ilc.lexoauth.config.OperationsProperties.class,it.cnr.ilc.lexoauth.config.SecurityProperties.class,it.cnr.ilc.lexoauth.config.RetentionProperties.class,it.cnr.ilc.lexoauth.config.DatabaseProperties.class,it.cnr.ilc.lexoauth.config.PresenceProperties.class})
@org.springframework.scheduling.annotation.EnableScheduling
public class LexoAuthApplication {
    public static void main(String[] args) {
        SpringApplication app = new SpringApplication(LexoAuthApplication.class);
        if (java.util.Arrays.asList(args).contains("create-admin")) {
            app.setWebApplicationType(org.springframework.boot.WebApplicationType.NONE);
            try (var context = app.run(args)) {
                context.getBean(it.cnr.ilc.lexoauth.user.BootstrapAdmin.class).run(args);
            }
        } else {
            app.run(args);
        }
    }
}
