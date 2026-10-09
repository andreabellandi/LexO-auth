package it.cnr.ilc.lexoauth.audit;

import java.math.BigDecimal;
import java.util.*;
import org.springframework.stereotype.Component;
import tools.jackson.databind.*;

/** Canonical convention: sorted object keys, original array order, normalized decimal numbers. */
@Component
public class CanonicalJson {
    private final ObjectMapper json;
    public CanonicalJson(ObjectMapper json) { this.json=json; }
    public Object value(JsonNode node) {
        if(node==null || node.isNull()) return null;
        if(node.isObject()) {
            var result=new TreeMap<String,Object>(); node.properties().forEach(e->result.put(e.getKey(),value(e.getValue()))); return result;
        }
        if(node.isArray()) { var result=new ArrayList<Object>(); node.forEach(n->result.add(value(n)));return result; }
        if(node.isNumber()) return new BigDecimal(node.asText()).stripTrailingZeros();
        if(node.isBoolean()) return node.asBoolean();
        return node.asText();
    }
    public String write(Object value) { return json.writeValueAsString(value(json.readTree(json.writeValueAsBytes(value)))); }
}
