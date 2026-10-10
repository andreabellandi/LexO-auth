package it.cnr.ilc.lexoauth.config;

import org.springframework.context.annotation.*;
import org.springframework.boot.jackson.autoconfigure.JsonFactoryBuilderCustomizer;
import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;

@Configuration
public class JsonConfiguration {
    @Bean JsonMapperBuilderCustomizer exactNumbers() {
        return builder->builder.enable(tools.jackson.databind.DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS,
                tools.jackson.databind.DeserializationFeature.USE_BIG_INTEGER_FOR_INTS,
                tools.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .enable(tools.jackson.databind.cfg.EnumFeature.FAIL_ON_NUMBERS_FOR_ENUMS)
                .withCoercionConfig(tools.jackson.databind.type.LogicalType.Textual,c-> {
                    for(var shape:new tools.jackson.databind.cfg.CoercionInputShape[]{
                            tools.jackson.databind.cfg.CoercionInputShape.Integer,
                            tools.jackson.databind.cfg.CoercionInputShape.Float,
                            tools.jackson.databind.cfg.CoercionInputShape.Boolean})
                        c.setCoercion(shape,tools.jackson.databind.cfg.CoercionAction.Fail);
                });
    }
    @Bean JsonFactoryBuilderCustomizer boundedJson() {
        return builder->builder.streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(64)
                .maxStringLength(1024*1024).maxNumberLength(128).build()).enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION);
    }
}
