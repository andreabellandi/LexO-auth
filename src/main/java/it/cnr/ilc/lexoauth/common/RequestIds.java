package it.cnr.ilc.lexoauth.common;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestIds extends OncePerRequestFilter {
    public static String get(HttpServletRequest request) {
        return String.valueOf(request.getAttribute("requestId"));
    }
    @Override protected void doFilterInternal(HttpServletRequest request,HttpServletResponse response,FilterChain chain)
            throws ServletException,IOException {
        String id = request.getHeader("X-Request-ID");
        if(id==null || !id.matches("[A-Za-z0-9._-]{1,128}")) id=UUID.randomUUID().toString();
        request.setAttribute("requestId",id); response.setHeader("X-Request-ID",id);
        response.setHeader("Cache-Control","no-store"); MDC.put("requestId",id);
        long started=System.nanoTime();
        try { chain.doFilter(request,response); } finally { log(request,response,started);MDC.remove("requestId"); }
    }
    private static void log(HttpServletRequest request,HttpServletResponse response,long started) {
        Object pattern=request.getAttribute(org.springframework.web.servlet.HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        String route=pattern==null?"unmatched":pattern.toString();
        // The route is a server-declared template, never the caller's raw path/query.
        org.slf4j.LoggerFactory.getLogger(RequestIds.class).atInfo().addKeyValue("route",route)
                .addKeyValue("httpStatus",response.getStatus()).addKeyValue("durationMs",(System.nanoTime()-started)/1_000_000)
                .log("HTTP request completed");
    }
}
