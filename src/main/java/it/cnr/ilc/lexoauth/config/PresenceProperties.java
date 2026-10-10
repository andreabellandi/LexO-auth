package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("lexo.presence")
public record PresenceProperties(@DefaultValue("120") @Min(30) @Max(86400) long idleAfterSeconds) {}
