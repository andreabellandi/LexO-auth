package it.cnr.ilc.lexoauth.common;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

/** Runs inside HTTP security auditing, before authentication and JSON parsing. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE+2)
public class RequestBodyLimit extends OncePerRequestFilter {
    private final ObjectMapper mapper;
    public RequestBodyLimit(ObjectMapper mapper) { this.mapper=mapper; }

    @Override protected void doFilterInternal(HttpServletRequest request,HttpServletResponse response,FilterChain chain)
            throws ServletException,IOException {
        int max=limit(request.getRequestURI());
        if(request.getContentLengthLong()>max) {
            Problems.write(request,response,413,"REQUEST_TOO_LARGE",mapper);return;
        }
        try { chain.doFilter(new CachedRequest(request,readBounded(request.getInputStream(),max)),response); }
        catch(ApiException ex) {
            if(!"REQUEST_TOO_LARGE".equals(ex.code()) || response.isCommitted()) throw ex;
            response.resetBuffer();Problems.write(request,response,ex.status(),ex.code(),mapper);
        }
    }

    static int limit(String path) {
        if(path.equals("/api/v1/internal/audit-events")) return 1024*1024;
        if(Set.of("/api/v1/internal/resources/upsert","/api/v1/internal/resources/deactivate",
                "/api/v1/internal/resources/sync/batch","/api/v1/internal/authorization/filter").contains(path)) return 4*1024*1024;
        return path.equals("/api/v1/internal/authorization/check")?16384:32768;
    }

    private static byte[] readBounded(ServletInputStream input,int max) throws IOException {
        var body=new ByteArrayOutputStream(Math.min(max,8192));
        byte[] buffer=new byte[8192];int total=0;
        for(int size;(size=input.read(buffer,0,Math.min(buffer.length,max-total+1)))!=-1;) {
            total+=size;if(total>max) throw new ApiException(413,"REQUEST_TOO_LARGE");
            body.write(buffer,0,size);
        }
        return body.toByteArray();
    }

    static final class CachedRequest extends HttpServletRequestWrapper {
        private final ByteArrayInputStream body;
        private ServletInputStream stream;
        private BufferedReader reader;
        private boolean streamRequested;
        CachedRequest(HttpServletRequest request,byte[] body) { super(request);this.body=new ByteArrayInputStream(body); }
        @Override public ServletInputStream getInputStream() {
            if(reader!=null) throw new IllegalStateException("Reader already requested");
            streamRequested=true;return cachedStream();
        }
        @Override public BufferedReader getReader() throws IOException {
            if(streamRequested) throw new IllegalStateException("Input stream already requested");
            if(reader==null) reader=new BufferedReader(new InputStreamReader(cachedStream(),
                    getCharacterEncoding()==null?StandardCharsets.ISO_8859_1.name():getCharacterEncoding()));
            return reader;
        }
        private ServletInputStream cachedStream() {
            if(stream!=null) return stream;
            stream=new ServletInputStream() {
                @Override public int read() { return body.read(); }
                @Override public int read(byte[] bytes,int offset,int length) { return body.read(bytes,offset,length); }
                @Override public boolean isFinished() { return body.available()==0; }
                @Override public boolean isReady() { return true; }
                @Override public void setReadListener(ReadListener listener) {
                    throw new IllegalStateException("Nonblocking body reads are not supported");
                }
            };
            return stream;
        }
    }
}
