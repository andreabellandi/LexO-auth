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
                tools.jackson.databind.DeserializationFeature.USE_BIG_INTEGER_FOR_INTS);
    }
    @Bean JsonFactoryBuilderCustomizer boundedJson() {
        return builder->builder.streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(64)
                .maxStringLength(1024*1024).maxNumberLength(128).build()).enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION);
    }
}
