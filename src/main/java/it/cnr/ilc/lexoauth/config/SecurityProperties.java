package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import java.nio.file.Path;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("lexo.security")
public record SecurityProperties(
        @NotNull Path stateKeyFile,
        @Min(19456) @Max(262144) int argonMemoryKib,
        @Min(2) @Max(10) int argonIterations,
        @Min(1) @Max(8) int argonParallelism,
        @Min(3) @Max(100) int loginLimit,
        @Min(5) @Max(1000) int loginPrincipalLimit,
        @Min(5) @Max(10000) int loginIpLimit,
        @Min(60) @Max(86400) int loginWindowSeconds,
        @Min(60) @Max(86400) int loginBlockSeconds,
        @Min(1) @Max(30) int loginBackoffSeconds,
        @Min(1) @Max(1000) int refreshLimit,
        @Min(15) @Max(3600) int refreshWindowSeconds,
        @Min(1) @Max(100) int passwordLimit,
        @Min(60) @Max(86400) int passwordWindowSeconds,
        @Min(1) @Max(10000) int adminLimit,
        @Min(15) @Max(3600) int adminWindowSeconds) {}
