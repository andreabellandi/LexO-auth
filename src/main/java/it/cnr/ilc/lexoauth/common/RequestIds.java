package it.cnr.ilc.lexoauth.common;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.UUID;
import java.util.Set;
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
        String path=request.getRequestURI();
        int max;
        if(path.equals("/api/v1/internal/audit-events")) max=1024*1024;
        else if(Set.of("/api/v1/internal/resources/upsert","/api/v1/internal/resources/deactivate",
                "/api/v1/internal/resources/sync/batch","/api/v1/internal/authorization/filter").contains(path)) max=4*1024*1024;
        else max=path.equals("/api/v1/internal/authorization/check") ? 16384 : 32768;
        if(request.getContentLengthLong()>max) {
            Problems.write(request,response,413,"REQUEST_TOO_LARGE",new tools.jackson.databind.ObjectMapper());
            log(request,response,started);
            MDC.remove("requestId"); return;
        }
        var bounded=new HttpServletRequestWrapper(request) {
            @Override public ServletInputStream getInputStream() throws IOException {
                ServletInputStream input=super.getInputStream();
                return new ServletInputStream() {
                    private int count;
                    private void add(int size) { count+=size; if(count>max) throw new ApiException(413,"REQUEST_TOO_LARGE"); }
                    @Override public int read() throws IOException { int value=input.read(); if(value!=-1) add(1); return value; }
                    @Override public int read(byte[] bytes,int offset,int length) throws IOException {
                        int size=input.read(bytes,offset,length); if(size>0) add(size); return size;
                    }
                    @Override public boolean isFinished() { return input.isFinished(); }
                    @Override public boolean isReady() { return input.isReady(); }
                    @Override public void setReadListener(ReadListener listener) { input.setReadListener(listener); }
                };
            }
        };
        try { chain.doFilter(bounded,response); } finally { log(request,response,started);MDC.remove("requestId"); }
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
