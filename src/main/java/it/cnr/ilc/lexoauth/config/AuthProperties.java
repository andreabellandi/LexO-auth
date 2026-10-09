package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import java.nio.file.Path;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("lexo")
public record AuthProperties(
        @NotBlank String issuer, @NotBlank String audience,
        @NotNull Path privateKeyFile, @NotBlank String activeKid,
        List<Path> previousPublicKeyFiles,
        @NotNull Path serviceKeyFile, Path previousServiceKeyFile,
        @NotEmpty List<String> allowedOrigins,
        boolean cookieSecure,
        @Min(60) @Max(900) long accessTtlSeconds,
        @Min(900) long refreshAbsoluteTtlSeconds,
        @Min(300) long refreshIdleTtlSeconds,
        @Min(1) @Max(90) long presenceOnlineWindowSeconds) {
    public AuthProperties {
        previousPublicKeyFiles = previousPublicKeyFiles == null ? List.of() : List.copyOf(previousPublicKeyFiles);
        if(previousServiceKeyFile!=null && previousServiceKeyFile.toString().isBlank()) previousServiceKeyFile=null;
    }
}
