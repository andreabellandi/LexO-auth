package it.cnr.ilc.lexoauth.audit;

import it.cnr.ilc.lexoauth.common.RequestIds;
import it.cnr.ilc.lexoauth.security.Secrets;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.Set;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Records HTTP rejection metadata after business transactions have ended. No bodies/headers/URLs. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE+1)
public class HttpSecurityAudit extends OncePerRequestFilter {
    private final LocalAudit audit;
    private final Secrets secrets;
    public HttpSecurityAudit(LocalAudit audit,Secrets secrets) { this.audit=audit;this.secrets=secrets; }
    @Override protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain) throws ServletException,IOException {
        try { chain.doFilter(req,res); }
        finally {
            String code=req.getAttribute("problemCode") instanceof String value?value:res.getStatus()==403?"FORBIDDEN":"HTTP_REJECTED";
            // Login failures are already audited with canonical username pseudonyms.
            if(res.getStatus()>=400 && !(req.getRequestURI().equals("/api/v1/auth/login") && code.equals("INVALID_CREDENTIALS"))) {
                var principal=req.getAttribute("principal") instanceof LiveIdentity.Principal p?p:null;
                String type=code.equals("CSRF_INVALID") || code.equals("ORIGIN_FORBIDDEN")?"CSRF_REJECTED":
                        code.equals("INVALID_SERVICE_KEY")?"SERVICE_KEY_REJECTED":res.getStatus()==401?"TOKEN_REJECTED":
                        res.getStatus()==403?"ACCESS_DENIED":"HTTP_REJECTED";
                try { audit.security(principal==null?null:principal.user().id(),type,null,secrets.pseudonym("ip",req.getRemoteAddr()),RequestIds.get(req),code); }
                catch(DataAccessException ex) {
                    // A rejected request stays rejected during DB outages. Never log SQL or exception messages.
                    LoggerFactory.getLogger(HttpSecurityAudit.class).warn("Security audit unavailable; request remains denied");
                }
            }
        }
    }
}
