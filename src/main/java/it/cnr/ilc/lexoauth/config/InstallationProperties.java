package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import java.nio.file.Path;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("lexo.installation")
public record InstallationProperties(@DefaultValue("true") boolean enabled,
        @DefaultValue("./data/installation.token") @NotNull Path tokenFile,
        @DefaultValue("1800") @Min(300) @Max(86400) int tokenTtlSeconds,
        @DefaultValue("5") @Min(1) @Max(100) int attemptLimit,
        @DefaultValue("900") @Min(60) @Max(86400) int attemptWindowSeconds) {}
