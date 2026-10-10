package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.common.*;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;

class RequestBodyLimitTest {
    private final RequestBodyLimit filter=new RequestBodyLimit(new ObjectMapper());
    private MockHttpServletRequest request(String path,byte[] body,long length) {
        var request=new MockHttpServletRequest("POST",path) {
            @Override public long getContentLengthLong() { return length; }
            @Override public int getContentLength() { return (int)length; }
        };
        request.setContent(body);request.setCharacterEncoding("UTF-8");request.setAttribute("requestId","body-unit");
        return request;
    }
    @Test void routeBudgetsAcceptBoundaryAndRejectOneExtraByteBeforeHandler() throws Exception {
        var budgets=Map.of("/api/v1/auth/login",32768,"/api/v1/internal/authorization/check",16384,
                "/api/v1/internal/audit-events",1048576,"/api/v1/internal/resources/sync/batch",4194304);
        for(var budget:budgets.entrySet()) {
            byte[] body=new byte[budget.getValue()];Arrays.fill(body,(byte)' ');
            filter.doFilter(request(budget.getKey(),body,-1),new MockHttpServletResponse(),(req,res)->
                    assertThat(req.getInputStream().readAllBytes()).isEqualTo(body));
            var response=new MockHttpServletResponse();var invoked=new AtomicBoolean();
            filter.doFilter(request(budget.getKey(),new byte[body.length+1],-1),response,(req,res)->invoked.set(true));
            assertThat(invoked).isFalse();assertThat(response.getStatus()).isEqualTo(413);
            assertThat(response.getContentAsString()).contains("REQUEST_TOO_LARGE","body-unit");
        }
    }
    @Test void unknownLengthValidJsonWithOversizedTrailingDataIsRejectedBeforeMutation() throws Exception {
        byte[] payload=("{\"username\":\"sample\",\"password\":\"credential\"}"+" ".repeat(32768)).getBytes(StandardCharsets.UTF_8);
        var response=new MockHttpServletResponse();var invoked=new AtomicBoolean();
        filter.doFilter(request("/api/v1/auth/login",payload,-1),response,(req,res)->invoked.set(true));
        assertThat(invoked).isFalse();assertThat(response.getStatus()).isEqualTo(413);
        assertThat(response.getContentAsString()).doesNotContain("credential");
    }
    @Test void dishonestSmallDeclaredLengthCannotBypassActualByteBudget() throws Exception {
        var response=new MockHttpServletResponse();
        filter.doFilter(request("/api/v1/auth/login",new byte[32769],1),response,(req,res)->fail("Oversized body reached handler"));
        assertThat(response.getStatus()).isEqualTo(413);
    }
    @Test void declaredOversizeIsRejectedWithoutReadingBody() throws Exception {
        var request=request("/api/v1/auth/login",new byte[0],Long.MAX_VALUE);
        var response=new MockHttpServletResponse();
        filter.doFilter(request,response,(req,res)->fail("Oversized body reached handler"));
        assertThat(response.getStatus()).isEqualTo(413);
    }
    @Test void repeatedStreamAccessKeepsPositionAndSupportsBulkAndSkip() throws Exception {
        byte[] body="abcdefghijklmnop".getBytes(StandardCharsets.UTF_8);
        filter.doFilter(request("/api/v1/auth/login",body,-1),new MockHttpServletResponse(),(req,res)-> {
            var http=(HttpServletRequest)req;var stream=http.getInputStream();
            assertThat(stream.read()).isEqualTo('a');assertThat(stream.skip(3)).isEqualTo(3);
            assertThat(http.getInputStream()).isSameAs(stream);
            assertThat(stream.readAllBytes()).isEqualTo("efghijklmnop".getBytes(StandardCharsets.UTF_8));
            assertThat(stream.isFinished()).isTrue();
            assertThatThrownBy(http::getReader).isInstanceOf(IllegalStateException.class);
        });
    }
    @Test void readerPreservesUtf8AndCannotBeMixedWithStream() throws Exception {
        String body="Unicode 🔒 e accenti è";
        filter.doFilter(request("/api/v1/auth/login",body.getBytes(StandardCharsets.UTF_8),-1),new MockHttpServletResponse(),(req,res)-> {
            var http=(HttpServletRequest)req;var reader=http.getReader();
            assertThat(reader.readLine()).isEqualTo(body);assertThat(http.getReader()).isSameAs(reader);
            assertThatThrownBy(http::getInputStream).isInstanceOf(IllegalStateException.class);
        });
    }
}
