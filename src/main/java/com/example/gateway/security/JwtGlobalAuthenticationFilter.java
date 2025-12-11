package com.example.gateway.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import reactor.core.publisher.Mono;

import java.util.List;

@Component
public class JwtGlobalAuthenticationFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(JwtGlobalAuthenticationFilter.class);

    public static final String HEADER_USERNAME = "X-User-Name";
    public static final String HEADER_ROLES = "X-User-Roles";

    private final JwtUtils jwtUtils;

    private final List<String> publicEndpoints = List.of(
            "/auth/login",
            "/auth/register",
            "/auth/refresh",
            "/auth/validate",
            "/actuator/health",
            "/actuator/info"
    );

    public JwtGlobalAuthenticationFilter(JwtUtils jwtUtils) {
        this.jwtUtils = jwtUtils;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {

        ServerHttpRequest request = exchange.getRequest();
        String path = request.getURI().getPath();

        log.debug("Incoming request path: {}", path);

        if (HttpMethod.OPTIONS.equals(request.getMethod())) {
            log.debug("OPTIONS request allowed.");
            return chain.filter(exchange);
        }

        if (isPublic(path)) {
            log.debug("Public endpoint: {}", path);
            return chain.filter(exchange);
        }

        String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);

        log.debug("Received Authorization header: {}", authHeader);

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            log.error("Authorization header missing or invalid");
            return unauthorized(exchange, "Missing or invalid Authorization header");
        }

        String token = authHeader.substring(7).trim();
        log.debug("Extracted JWT token: {}", token);

        if (!jwtUtils.isValid(token)) {
            log.error("JWT token is invalid or expired");
            return unauthorized(exchange, "Invalid or expired token");
        }

        String username = jwtUtils.getUsername(token);
        List<String> roles = jwtUtils.getRoles(token);

        log.info("Authenticated user={} | roles={}", username, roles);

        ServerHttpRequest mutated = request.mutate()
                .header(HEADER_USERNAME, username)
                .header(HEADER_ROLES, String.join(",", roles))
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .build();

        return chain.filter(exchange.mutate().request(mutated).build());
    }

    private boolean isPublic(String path) {
        return publicEndpoints.stream().anyMatch(path::startsWith);
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange, String message) {
        log.error("UNAUTHORIZED: {}", message);
        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
        exchange.getResponse().getHeaders().add(
                HttpHeaders.WWW_AUTHENTICATE,
                "Bearer error=\"invalid_token\", error_description=\"" + message + "\""
        );
        return exchange.getResponse().setComplete();
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 5;
    }
}
