package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("lexo.database")
public record DatabaseProperties(
        @DefaultValue("3000") @Min(500) @Max(60000) long poolTimeoutMs,
        @DefaultValue("1000") @Min(250) @Max(10000) long validationTimeoutMs,
        @DefaultValue("3") @Min(1) @Max(60) int connectTimeoutSeconds,
        @DefaultValue("10") @Min(2) @Max(300) int socketTimeoutSeconds,
        @DefaultValue("5") @Min(1) @Max(120) int queryTimeoutSeconds) {
    @AssertTrue(message="Database validation timeout must be below the pool timeout")
    public boolean isValidationWindowValid() { return validationTimeoutMs<poolTimeoutMs; }
    @AssertTrue(message="Database query timeout must be below the socket timeout")
    public boolean isQueryWindowValid() { return queryTimeoutSeconds<socketTimeoutSeconds; }

    public void validateJdbcUrl(String url) {
        // pgJDBC URL parameters override Properties; keep advertised timeout
        // controls in a single place and prevent accidental zero/infinite values.
        int query=url.indexOf('?');if(query<0) return;
        for(String item:url.substring(query+1).split("&")) {
            String key=java.net.URLDecoder.decode(item.split("=",2)[0],java.nio.charset.StandardCharsets.UTF_8);
            if(key.equalsIgnoreCase("connectTimeout") || key.equalsIgnoreCase("socketTimeout"))
                throw new IllegalStateException("Configure database timeouts through DB_* variables, not the JDBC URL");
        }
    }
}
