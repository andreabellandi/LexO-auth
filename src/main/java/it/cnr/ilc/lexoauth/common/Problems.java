package it.cnr.ilc.lexoauth.common;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.util.Map;
import org.springframework.dao.DataAccessException;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import tools.jackson.databind.ObjectMapper;

@RestControllerAdvice
public class Problems {
    public static Map<String,Object> body(int status, String code, String requestId) {
        return Map.of("type", "urn:lexo:problem:" + code.toLowerCase(java.util.Locale.ROOT),
                "title", HttpStatus.valueOf(status).getReasonPhrase(), "status", status,
                "detail", "The request could not be completed", "code", code, "requestId", requestId);
    }
    @ExceptionHandler(ApiException.class)
    ResponseEntity<Map<String,Object>> api(ApiException ex, HttpServletRequest request) {
        request.setAttribute("problemCode",ex.code());
        var builder = ResponseEntity.status(ex.status()).contentType(MediaType.APPLICATION_PROBLEM_JSON);
        if (ex.status() == 401) builder.header("WWW-Authenticate", "Bearer");
        if (ex.status() == 429) builder.header("Retry-After", Long.toString(ex instanceof RateLimitException rate?rate.retryAfterSeconds():900));
        return builder.body(body(ex.status(),ex.code(), RequestIds.get(request)));
    }
    @ExceptionHandler({MethodArgumentNotValidException.class,HttpMessageNotReadableException.class,
        org.springframework.web.method.annotation.MethodArgumentTypeMismatchException.class,
        jakarta.validation.ConstraintViolationException.class,IllegalArgumentException.class})
    ResponseEntity<Map<String,Object>> invalid(Exception ex, HttpServletRequest request) {
        // JSON parsers may wrap a streaming body-limit exception. Preserve 413.
        Throwable cause=ex;
        for(int depth=0;cause!=null && depth<16;depth++,cause=cause.getCause())
            if(cause instanceof ApiException api && api.status()==413 && "REQUEST_TOO_LARGE".equals(api.code())) return api(api,request);
        return api(new ApiException(400,"INVALID_REQUEST"),request);
    }
    @ExceptionHandler({DataAccessException.class,CannotCreateTransactionException.class})
    ResponseEntity<Map<String,Object>> unavailable(Exception ex, HttpServletRequest request) {
        return api(new ApiException(503,"AUTH_SERVICE_UNAVAILABLE"),request);
    }
    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String,Object>> unexpected(Exception ex,HttpServletRequest request) {
        if(ex instanceof org.springframework.web.ErrorResponse error && error.getStatusCode().is4xxClientError()) {
            int status=error.getStatusCode().value();
            String code=switch(status) {
                case 404 -> "NOT_FOUND";case 405 -> "METHOD_NOT_ALLOWED";
                case 406 -> "NOT_ACCEPTABLE";case 415 -> "UNSUPPORTED_MEDIA_TYPE";
                default -> "INVALID_REQUEST";
            };
            return api(new ApiException(status,code),request);
        }
        return api(new ApiException(500,"INTERNAL_ERROR"),request);
    }
    public static void write(HttpServletRequest request, HttpServletResponse response,
                             int status, String code, ObjectMapper mapper) throws java.io.IOException {
        response.setStatus(status); response.setContentType("application/problem+json");
        request.setAttribute("problemCode",code);
        if(status==401) response.setHeader("WWW-Authenticate","Bearer");
        if(status==429 && !response.containsHeader("Retry-After")) response.setHeader("Retry-After","900");
        mapper.writeValue(response.getOutputStream(),body(status,code,RequestIds.get(request)));
    }
}
