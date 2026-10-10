package it.cnr.ilc.lexoauth.installation;

import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnWebApplication(type=ConditionalOnWebApplication.Type.SERVLET)
public class InstallationStartup implements ApplicationRunner {
    private final InstallationService service;
    public InstallationStartup(InstallationService service) { this.service=service; }
    @Override public void run(ApplicationArguments arguments) {
        if(service.initialize(false)) org.slf4j.LoggerFactory.getLogger(InstallationStartup.class)
                .info("First installation code written to the configured private local file");
    }
}
