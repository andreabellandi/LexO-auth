package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.audit.*;
import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.security.Secrets;
import jakarta.servlet.*;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.mock.web.*;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class HttpSecurityBoundaryTest {
    private final LocalAudit audit=mock(LocalAudit.class);
    private final Secrets secrets;
    private final ObjectMapper mapper=new ObjectMapper();
    HttpSecurityBoundaryTest() throws java.io.IOException {
        secrets=new Secrets(TestKeys.properties(),SecuritySettingsTest.settings(TestKeys.STATE,19456,2,1));
    }
    private MockHttpServletResponse perform(FilterChain handler) throws Exception {
        var request=new MockHttpServletRequest("GET","/api/v1/auth/me");request.setRemoteAddr("192.0.2.98");
        var response=new MockHttpServletResponse();
        new RequestIds().doFilter(request,response,(req,res)->new HttpSecurityAudit(audit,secrets,mapper).doFilter(req,res,handler));
        assertThat(response.getHeader("X-Request-ID")).isNotBlank();assertThat(org.slf4j.MDC.get("requestId")).isNull();
        return response;
    }
    @Test void earlyDatabaseFailureReturns503AndRemainsDeniedWhenAuditUnavailable() throws Exception {
        doThrow(new DataAccessResourceFailureException("postgres-password-never-log")).when(audit)
                .security(any(),anyString(),any(),any(),anyString(),anyString());
        var response=perform((req,res)->{ throw new DataAccessResourceFailureException("connection-url-secret"); });
        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentAsString()).contains("AUTH_SERVICE_UNAVAILABLE").doesNotContain("postgres-password","connection-url");
        verify(audit).security(isNull(),eq("AUTH_SERVICE_UNAVAILABLE"),isNull(),eq(secrets.pseudonym("ip","192.0.2.98")),anyString(),eq("AUTH_SERVICE_UNAVAILABLE"));
    }
    @Test void unexpectedFilterFailureReturnsSanitized500AndRecordsOneEvent() throws Exception {
        var response=perform((req,res)->{ throw new ServletException("credential-hidden-in-exception"); });
        assertThat(response.getStatus()).isEqualTo(500);
        assertThat(response.getContentAsString()).contains("INTERNAL_ERROR").doesNotContain("credential-hidden");
        verify(audit,times(1)).security(isNull(),eq("HTTP_REJECTED"),isNull(),anyString(),anyString(),eq("INTERNAL_ERROR"));
    }
    @Test void firewallRejectionUsesSanitized400WithoutPathDetails() throws Exception {
        var response=perform((req,res)->{ throw new org.springframework.security.web.firewall.RequestRejectedException("raw-url-with-token"); });
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentAsString()).contains("INVALID_REQUEST").doesNotContain("raw-url");
        verify(audit).security(isNull(),eq("HTTP_REJECTED"),isNull(),anyString(),anyString(),eq("INVALID_REQUEST"));
    }
    @Test void rejectedRequestStaysRejectedDuringAuditOutage() throws Exception {
        doThrow(new DataAccessResourceFailureException("sensitive-sql")).when(audit)
                .security(any(),anyString(),any(),any(),anyString(),anyString());
        var response=perform((req,res)->Problems.write((jakarta.servlet.http.HttpServletRequest)req,
                (jakarta.servlet.http.HttpServletResponse)res,401,"INVALID_TOKEN",mapper));
        assertThat(response.getStatus()).isEqualTo(401);assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Bearer");
        assertThat(response.getContentAsString()).contains("INVALID_TOKEN").doesNotContain("sensitive-sql");
    }
    @Test void transactionAcquisitionFailureReturns503EvenWhenAuditCannotOpenTransaction() throws Exception {
        doThrow(new org.springframework.transaction.CannotCreateTransactionException("audit-secret")).when(audit)
                .security(any(),anyString(),any(),any(),anyString(),anyString());
        var response=perform((req,res)->{ throw new ServletException(new org.springframework.transaction.CannotCreateTransactionException("database-secret")); });
        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentAsString()).contains("AUTH_SERVICE_UNAVAILABLE").doesNotContain("database-secret","audit-secret");
        verify(audit,times(1)).security(isNull(),eq("AUTH_SERVICE_UNAVAILABLE"),isNull(),anyString(),anyString(),eq("AUTH_SERVICE_UNAVAILABLE"));
    }
    @Test void transactionAcquisitionFailureInAuditPreservesOriginal401() throws Exception {
        doThrow(new org.springframework.transaction.CannotCreateTransactionException("audit-secret")).when(audit)
                .security(any(),anyString(),any(),any(),anyString(),anyString());
        var response=perform((req,res)->Problems.write((jakarta.servlet.http.HttpServletRequest)req,
                (jakarta.servlet.http.HttpServletResponse)res,401,"INVALID_TOKEN",mapper));
        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentAsString()).contains("INVALID_TOKEN").doesNotContain("audit-secret");
    }
    @Test void mvcTransactionAcquisitionFailureReturnsSanitized503() throws Exception {
        var mvc=org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(new TransactionFailureController())
                .setControllerAdvice(new Problems()).build();
        var response=mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/transaction-failure"))
                .andReturn().getResponse();
        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentAsString()).contains("AUTH_SERVICE_UNAVAILABLE").doesNotContain("database-secret");
    }
    @org.springframework.web.bind.annotation.RestController
    static class TransactionFailureController {
        @org.springframework.web.bind.annotation.GetMapping("/transaction-failure")
        String fail() { throw new org.springframework.transaction.CannotCreateTransactionException("database-secret"); }
    }
}
