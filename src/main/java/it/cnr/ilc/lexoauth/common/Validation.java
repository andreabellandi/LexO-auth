package it.cnr.ilc.lexoauth.common;

import java.net.URI;
import java.util.*;

public final class Validation {
    private Validation() {}
    public static String username(String value) {
        if(value==null || !value.matches("[A-Za-z0-9][A-Za-z0-9._-]{2,63}")) throw new ApiException(400,"INVALID_REQUEST");
        return value.toLowerCase(Locale.ROOT);
    }
    public static void password(String value) {
        int length=value==null?0:value.codePointCount(0,value.length());
        if(length<12 || length>128) throw new ApiException(422,"INVALID_PASSWORD");
    }
    public static void iri(String value) {
        try {
            if(value==null || value.length()>2048 || value.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c)))
                throw new IllegalArgumentException();
            if(!new URI(value).isAbsolute()) throw new IllegalArgumentException();
        } catch(Exception ex) { throw new ApiException(400,"INVALID_RESOURCE_SET"); }
    }
    public static List<String> uris(List<String> values,int min,int max) {
        if(values==null || values.size()<min || values.size()>max || new HashSet<>(values).size()!=values.size())
            throw new ApiException(400,"INVALID_RESOURCE_SET");
        values.forEach(Validation::iri); return List.copyOf(values);
    }
}
