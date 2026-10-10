package it.cnr.ilc.lexoauth.audit;

import it.cnr.ilc.lexoauth.common.RequestIds;
import it.cnr.ilc.lexoauth.common.Problems;
import it.cnr.ilc.lexoauth.security.Secrets;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Records HTTP rejection metadata after business transactions have ended. No bodies/headers/URLs. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE+1)
public class HttpSecurityAudit extends OncePerRequestFilter {
    private final LocalAudit audit;
    private final Secrets secrets;
    private final tools.jackson.databind.ObjectMapper mapper;
    public HttpSecurityAudit(LocalAudit audit,Secrets secrets,tools.jackson.databind.ObjectMapper mapper) {
        this.audit=audit;this.secrets=secrets;this.mapper=mapper;
    }
    @Override protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain) throws ServletException,IOException {
        try { chain.doFilter(req,res); }
        catch(Exception ex) {
            if(res.isCommitted()) {
                req.setAttribute("problemCode","INTERNAL_ERROR");
                throw ex;
            }
            res.resetBuffer();
            Throwable cause=ex;
            String code="INTERNAL_ERROR";int status=500;
            for(int depth=0;cause!=null && depth<16;depth++,cause=cause.getCause()) {
                if(cause instanceof DataAccessException || cause instanceof CannotCreateTransactionException) { status=503;code="AUTH_SERVICE_UNAVAILABLE";break; }
                if(cause instanceof org.springframework.security.web.firewall.RequestRejectedException) { status=400;code="INVALID_REQUEST";break; }
                if(cause instanceof it.cnr.ilc.lexoauth.common.ApiException api) { status=api.status();code=api.code();break; }
            }
            Problems.write(req,res,status,code,mapper);
        }
        finally {
            String code=req.getAttribute("problemCode") instanceof String value?value:res.getStatus()==403?"FORBIDDEN":"HTTP_REJECTED";
            // Login failures are already audited with canonical username pseudonyms.
            if((res.getStatus()>=400 || code.equals("INTERNAL_ERROR")) && !(req.getRequestURI().equals("/api/v1/auth/login") && code.equals("INVALID_CREDENTIALS"))) {
                var principal=req.getAttribute("principal") instanceof LiveIdentity.Principal p?p:null;
                String type=code.equals("ORIGIN_FORBIDDEN")?"CORS_REJECTED":code.equals("CSRF_INVALID")?"CSRF_REJECTED":
                        code.equals("AUTH_SERVICE_UNAVAILABLE")?"AUTH_SERVICE_UNAVAILABLE":
                        code.equals("REQUEST_TOO_LARGE")?"REQUEST_REJECTED":
                        code.equals("INVALID_SERVICE_KEY")?"SERVICE_KEY_REJECTED":res.getStatus()==401?"TOKEN_REJECTED":
                        res.getStatus()==403?"ACCESS_DENIED":"HTTP_REJECTED";
                try { audit.security(principal==null?null:principal.user().id(),type,null,secrets.pseudonym("ip",req.getRemoteAddr()),RequestIds.get(req),code); }
                catch(DataAccessException | CannotCreateTransactionException ex) {
                    // A rejected request stays rejected during DB outages. Never log SQL or exception messages.
                    LoggerFactory.getLogger(HttpSecurityAudit.class).warn("Security audit unavailable; request remains denied");
                }
            }
        }
    }
}
