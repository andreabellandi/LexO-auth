package it.cnr.ilc.lexoauth.audit;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;
import tools.jackson.databind.*;

@Component
public class AuditSanitizer {
    public record Content(Object changes,Object details) {}
    private static final Pattern JWT=Pattern.compile("[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}");
    private static final Pattern OPAQUE=Pattern.compile("^[A-Za-z0-9_+/=-]{43,}$");
    private final ObjectMapper json;
    public AuditSanitizer(ObjectMapper json) { this.json=json; }
    public String safeText(String value) { return (String)clean(json.readTree(json.writeValueAsBytes(value)),0,new boolean[2]); }
    private boolean sensitive(String key) {
        String k=key.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]","");
        return k.contains("password") || k.contains("secret") || k.contains("token") || k.contains("credential")
                || k.equals("authorization") || k.equals("apikey") || k.equals("privatekey") || k.equals("cookie");
    }
    private Object clean(JsonNode node,int depth,boolean[] redacted) {
        if(node==null || node.isNull()) return null;
        if(depth>32) { redacted[1]=true; return "[TRUNCATED]"; }
        if(node.isObject()) {
            var result=new TreeMap<String,Object>();
            node.properties().forEach(e->{
                if(sensitive(e.getKey())) { result.put(e.getKey(),"[REDACTED]");redacted[0]=true; }
                else result.put(e.getKey(),clean(e.getValue(),depth+1,redacted));
            }); return result;
        }
        if(node.isArray()) {var values=new ArrayList<Object>();node.forEach(n->values.add(clean(n,depth+1,redacted)));return values;}
        if(node.isTextual()) {
            String text=node.asText();
            if(JWT.matcher(text).find() || OPAQUE.matcher(text).matches() || text.contains("PRIVATE KEY")
                    || text.toLowerCase(Locale.ROOT).startsWith("bearer ")) {redacted[0]=true;return "[REDACTED]";}
            return text;
        }
        if(node.isBoolean()) return node.asBoolean();
        if(node.isNumber()) return new java.math.BigDecimal(node.asText());
        return null;
    }
    @SuppressWarnings("unchecked")
    public Content sanitize(JsonNode changes,JsonNode details) {
        boolean[] flags={false,false};Object safeChanges=clean(changes,0,flags),safeDetails=clean(details,0,flags);
        var metadata=new TreeMap<String,Object>();
        if(safeDetails instanceof Map<?,?> map) metadata.putAll((Map<String,Object>)map);
        int bytes=json.writeValueAsBytes(Arrays.asList(safeChanges,safeDetails)).length;
        if(bytes>65536) {
            var minimal=new TreeMap<String,Object>();
            if(safeChanges instanceof Map<?,?> map) {
                Object summary=map.get("summary"); if(summary instanceof String text) minimal.put("summary",text.substring(0,Math.min(text.length(),512)));
                Object predicates=map.get("predicates");
                if(predicates instanceof List<?> list) minimal.put("predicates",list.subList(0,Math.min(list.size(),16)));
            }
            safeChanges=changes==null?null:minimal;metadata.clear();metadata.put("originalContentBytes",bytes);flags[1]=true;
        }
        if(flags[0]) metadata.put("contentRedacted",true);
        if(flags[1]) metadata.put("contentTruncated",true);
        return new Content(safeChanges,metadata.isEmpty()?null:metadata);
    }
}
