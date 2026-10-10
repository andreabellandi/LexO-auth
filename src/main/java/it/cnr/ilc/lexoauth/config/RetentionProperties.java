package it.cnr.ilc.lexoauth.config;

import jakarta.validation.constraints.*;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("lexo.retention")
public record RetentionProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue("24") @Min(1) @Max(1200) int auditMonths,
        @DefaultValue("90") @Min(1) @Max(36500) int securityDays,
        @DefaultValue("24") @Min(24) @Max(87600) int accessHours,
        @DefaultValue("30") @Min(1) @Max(36500) int sessionDays,
        @DefaultValue("24") @Min(1) @Max(87600) int counterHours,
        @DefaultValue("1000") @Min(1) @Max(10000) int batchSize,
        @DefaultValue("60000") @Min(1000) @Max(86400000) long intervalMs) {}
