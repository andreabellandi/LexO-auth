package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import java.nio.file.Path;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties("lexo.database.provisioning")
public record DatabaseProvisioningProperties(@DefaultValue("true") boolean enabled,
        @DefaultValue("postgres") @Pattern(regexp="[A-Za-z_][A-Za-z0-9_]{0,62}") String maintenanceDatabase,
        String username,String password,Path passwordFile,
        @DefaultValue({"localhost","127.0.0.1","::1"}) @NotEmpty List<@NotBlank String> allowedHosts) {}
