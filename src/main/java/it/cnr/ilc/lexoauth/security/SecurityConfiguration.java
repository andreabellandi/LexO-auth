package it.cnr.ilc.lexoauth.security;

import it.cnr.ilc.lexoauth.config.AuthProperties;
import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.*;
import org.springframework.context.annotation.*;
import org.springframework.dao.DataAccessException;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.*;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

@Configuration
@org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication(type=org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication.Type.SERVLET)
public class SecurityConfiguration {
    @Bean org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer rejectedRequests(ObjectMapper mapper) {
        return web->web.requestRejectedHandler((request,response,exception)->
                Problems.write(request,response,400,"INVALID_REQUEST",mapper));
    }
    @Bean SecurityFilterChain security(HttpSecurity http,LiveIdentity identity,Secrets secrets,ObjectMapper mapper,
                                       AuthProperties properties,PersistentLimits limits,AuthMetrics metrics) throws Exception {
        var cors=new CorsConfiguration(); cors.setAllowedOrigins(properties.allowedOrigins()); cors.setAllowCredentials(true);
        cors.setAllowedMethods(List.of("GET","POST","PATCH","DELETE","OPTIONS"));
        cors.setAllowedHeaders(List.of("Authorization","Content-Type","X-CSRF-Token","X-Request-ID","If-Match"));
        cors.setExposedHeaders(List.of("X-Request-ID","ETag","Retry-After"));
        var source=new UrlBasedCorsConfigurationSource();
        var setupCors=new CorsConfiguration(cors);
        var setupHeaders=new ArrayList<>(cors.getAllowedHeaders());setupHeaders.add("X-LexO-Installation-Token");
        setupCors.setAllowedHeaders(setupHeaders);
        source.registerCorsConfiguration("/api/v1/auth/installation/**",setupCors);
        source.registerCorsConfiguration("/api/v1/**",cors);
        var corsFilter=new org.springframework.web.filter.CorsFilter(source);
        corsFilter.setCorsProcessor(new ProblemCorsProcessor(mapper));
        http.cors(c->c.disable()).addFilterAt(corsFilter,org.springframework.web.filter.CorsFilter.class).csrf(c->c.disable())
                .sessionManagement(c->c.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c->c.disable()).formLogin(c->c.disable()).httpBasic(c->c.disable())
                .exceptionHandling(c->c.authenticationEntryPoint((req,res,ex)->Problems.write(req,res,401,"INVALID_TOKEN",mapper))
                        .accessDeniedHandler((req,res,ex)->Problems.write(req,res,403,"FORBIDDEN",mapper)))
                .authorizeHttpRequests(c->c
                        .requestMatchers("/.well-known/jwks.json","/actuator/health/liveness","/actuator/health/readiness").permitAll()
                        .requestMatchers(org.springframework.http.HttpMethod.GET,"/install.html","/installation.js","/installation.css","/api/v1/auth/installation/status").permitAll()
                        .requestMatchers(org.springframework.http.HttpMethod.POST,"/api/v1/auth/installation/administrator").permitAll()
                        .requestMatchers("/api/v1/auth/csrf","/api/v1/auth/login","/api/v1/auth/refresh","/api/v1/auth/logout").permitAll()
                        .requestMatchers("/api/v1/internal/tokens/introspect","/api/v1/internal/authorization/check","/api/v1/internal/authorization/filter",
                                "/api/v1/internal/resources/upsert","/api/v1/internal/resources/deactivate","/api/v1/internal/tokens/revoked",
                                "/api/v1/internal/resources/sync/start","/api/v1/internal/resources/sync/batch","/api/v1/internal/resources/sync/complete",
                                "/api/v1/internal/audit-events","/actuator/prometheus").hasAuthority("SERVICE")
                        .requestMatchers(org.springframework.http.HttpMethod.GET,"/api/v1/users/*/resources","/api/v1/users/*/history","/api/v1/me/history").authenticated()
                        .requestMatchers(org.springframework.http.HttpMethod.GET,"/api/v1/users/*/sessions","/api/v1/audit/events").hasRole("ADMINISTRATOR")
                        .requestMatchers(org.springframework.http.HttpMethod.POST,"/api/v1/users/*/sessions/revoke").hasRole("ADMINISTRATOR")
                        .requestMatchers(org.springframework.http.HttpMethod.GET,"/api/v1/users","/api/v1/users/*").hasRole("ADMINISTRATOR")
                        .requestMatchers(org.springframework.http.HttpMethod.POST,"/api/v1/users","/api/v1/users/*/password-reset","/api/v1/users/*/resources","/api/v1/users/*/resources/removals").hasRole("ADMINISTRATOR")
                        .requestMatchers(org.springframework.http.HttpMethod.PATCH,"/api/v1/users/*").hasRole("ADMINISTRATOR")
                        .requestMatchers(org.springframework.http.HttpMethod.DELETE,"/api/v1/users/*").hasRole("ADMINISTRATOR")
                        .requestMatchers(org.springframework.http.HttpMethod.GET,"/api/v1/auth/me","/api/v1/resources","/api/v1/presence/online").authenticated()
                        .requestMatchers(org.springframework.http.HttpMethod.POST,"/api/v1/auth/change-password","/api/v1/auth/logout-all","/api/v1/presence/heartbeat","/api/v1/presence/activity").authenticated()
                        .anyRequest().denyAll())
                .addFilterBefore(new OncePerRequestFilter() {
                    @Override protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain)
                            throws IOException,ServletException {
                        String path=req.getRequestURI(); boolean internal=path.startsWith("/api/v1/internal/") || path.equals("/actuator/prometheus");
                        if(path.equals("/api/v1/internal/tokens/introspect") && req.getMethod().equals("POST")) metrics.introspection();
                        boolean optional=Set.of("/api/v1/auth/csrf","/api/v1/auth/login","/api/v1/auth/refresh","/api/v1/auth/logout",
                                "/api/v1/auth/installation/status","/api/v1/auth/installation/administrator").contains(path);
                        try {
                            if(internal && (req.getHeader("Origin")!=null || req.getHeader("Sec-Fetch-Site")!=null
                                    || !secrets.validServiceKey(req.getHeader("X-LexO-Service-Key")))) throw new ApiException(401,"INVALID_SERVICE_KEY");
                            if(!internal && req.getHeader("X-LexO-Service-Key")!=null) throw new ApiException(403,"FORBIDDEN");
                            String bearer=req.getHeader("Authorization");
                            boolean userRequired=path.contains("/internal/authorization/") || path.endsWith("/tokens/introspect");
                            if(!optional && bearer!=null) {
                                if(!bearer.startsWith("Bearer ")) throw new ApiException(401,"INVALID_TOKEN");
                                var principal=identity.authenticate(bearer.substring(7),path.equals("/api/v1/auth/change-password"));
                                var authorities=new ArrayList<SimpleGrantedAuthority>();
                                authorities.add(new SimpleGrantedAuthority("ROLE_"+principal.user().role()));
                                if(internal) authorities.add(new SimpleGrantedAuthority("SERVICE"));
                                req.setAttribute("principal",principal);
                                if(path.equals("/api/v1/auth/change-password"))
                                    limits.consume("password",principal.user().id().toString(),req.getRemoteAddr(),principal.user().id(),RequestIds.get(req));
                                if(principal.user().role()==it.cnr.ilc.lexoauth.user.Role.ADMINISTRATOR &&
                                        (path.equals("/api/v1/users") || path.startsWith("/api/v1/users/") || path.equals("/api/v1/audit/events")))
                                    limits.consume("admin",principal.user().id().toString(),req.getRemoteAddr(),principal.user().id(),RequestIds.get(req));
                                SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal,null,authorities));
                            } else if(internal) {
                                if(userRequired) throw new ApiException(401,"INVALID_TOKEN");
                                SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated("service",null,List.of(new SimpleGrantedAuthority("SERVICE"))));
                            }
                            chain.doFilter(req,res);
                        } catch(ApiException ex) { if(ex instanceof RateLimitException rate) res.setHeader("Retry-After",Long.toString(rate.retryAfterSeconds()));
                            Problems.write(req,res,ex.status(),ex.code(),mapper); }
                        catch(DataAccessException | CannotCreateTransactionException ex) { Problems.write(req,res,503,"AUTH_SERVICE_UNAVAILABLE",mapper); }
                        finally { SecurityContextHolder.clearContext(); }
                    }
                },UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
