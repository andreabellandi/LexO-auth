package it.cnr.ilc.lexoauth.security;

import it.cnr.ilc.lexoauth.common.Problems;
import jakarta.servlet.http.*;
import java.io.IOException;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.web.cors.*;
import tools.jackson.databind.ObjectMapper;

/** Uses Spring's allowlist checks, with sanitized problem responses on rejection. */
public class ProblemCorsProcessor extends DefaultCorsProcessor {
    private final ObjectMapper mapper;
    public ProblemCorsProcessor(ObjectMapper mapper) { this.mapper=mapper; }
    @Override public boolean processRequest(CorsConfiguration config,HttpServletRequest request,HttpServletResponse response)
            throws IOException {
        String path=request.getRequestURI();
        if((path.startsWith("/api/v1/internal/") || path.equals("/actuator/prometheus"))
                && (request.getHeader("Origin")!=null || request.getHeader("Sec-Fetch-Site")!=null)) {
            Problems.write(request,response,401,"INVALID_SERVICE_KEY",mapper);return false;
        }
        boolean allowed=super.processRequest(config,request,response);
        if(!allowed) Problems.write(request,response,403,"ORIGIN_FORBIDDEN",mapper);
        return allowed;
    }
    @Override protected void rejectRequest(ServerHttpResponse response) {
        // The superclass writes and flushes a plain-text response. Defer the body
        // to processRequest so every rejected preflight has the same JSON contract.
        response.setStatusCode(HttpStatus.FORBIDDEN);
    }
}
