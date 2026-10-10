package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.AuthProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication(exclude=org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration.class)
@EnableConfigurationProperties({AuthProperties.class,it.cnr.ilc.lexoauth.config.OperationsProperties.class,it.cnr.ilc.lexoauth.config.SecurityProperties.class,it.cnr.ilc.lexoauth.config.RetentionProperties.class,it.cnr.ilc.lexoauth.config.DatabaseProperties.class,it.cnr.ilc.lexoauth.config.PresenceProperties.class,it.cnr.ilc.lexoauth.config.InstallationProperties.class})
@org.springframework.scheduling.annotation.EnableScheduling
public class LexoAuthApplication {
    public static void main(String[] args) {
        var command=StartupCommand.parse(args);
        SpringApplication app = new SpringApplication(LexoAuthApplication.class);
        if (command.mode()!=StartupCommand.Mode.SERVER) {
            app.setWebApplicationType(org.springframework.boot.WebApplicationType.NONE);
            try (var context = app.run(args)) {
                if(command.mode()==StartupCommand.Mode.RENEW_INSTALLATION_CODE) {
                    boolean written=context.getBean(it.cnr.ilc.lexoauth.installation.InstallationService.class).initialize(true);
                    System.out.println(written?"Installation code renewed in the configured private file":"Installation is disabled or already completed");
                } else context.getBean(it.cnr.ilc.lexoauth.user.BootstrapAdmin.class).run(command.username());
            }
        } else {
            app.run(args);
        }
    }
}
