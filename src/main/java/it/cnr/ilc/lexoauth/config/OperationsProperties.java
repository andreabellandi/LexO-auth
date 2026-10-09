package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("lexo.operations")
public record OperationsProperties(@DefaultValue("3600") @Min(60) @Max(604800) long syncTimeoutSeconds) {}
