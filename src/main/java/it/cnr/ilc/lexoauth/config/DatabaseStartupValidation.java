package it.cnr.ilc.lexoauth.config;

import jakarta.validation.Validation;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/** Reject unsafe database configuration before any pool, migration or service is created. */
@Configuration(proxyBeanMethods=false)
public class DatabaseStartupValidation {
    @Bean static BeanFactoryPostProcessor databaseConfigurationPreflight(Environment environment) {
        return beanFactory->{
            var binder=Binder.get(environment);
            var properties=binder.bindOrCreate("lexo.database",DatabaseProperties.class);
            var installation=binder.bindOrCreate("lexo.installation",InstallationProperties.class);
            var provisioning=binder.bindOrCreate("lexo.database.provisioning",DatabaseProvisioningProperties.class);
            try(var factory=Validation.buildDefaultValidatorFactory()) {
                if(!factory.getValidator().validate(properties).isEmpty())
                    throw new IllegalStateException("Invalid database timeout configuration");
                if(!factory.getValidator().validate(installation).isEmpty())
                    throw new IllegalStateException("Invalid installation configuration");
                if(!factory.getValidator().validate(provisioning).isEmpty())
                    throw new IllegalStateException("Invalid database creation configuration");
            }
            properties.validateJdbcUrl(environment.getProperty("spring.datasource.url",""));
            // Hikari can have a separate JDBC URL, overriding spring.datasource.url.
            properties.validateJdbcUrl(binder.bind("spring.datasource.hikari.jdbc-url",String.class).orElse(""));
            DatabaseProvisioner.provision(environment,properties,provisioning);
        };
    }
}
