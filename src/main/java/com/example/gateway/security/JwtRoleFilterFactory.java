package com.example.gateway.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.stream.Collectors;

@Component
public class JwtRoleFilterFactory extends AbstractGatewayFilterFactory<JwtRoleFilterFactory.Config> {

    private static final Logger log = LoggerFactory.getLogger(JwtRoleFilterFactory.class);

    public static class Config {
        private List<String> allowedRoles = new ArrayList<>();
        public List<String> getAllowedRoles() { return allowedRoles; }
        public void setAllowedRoles(List<String> allowedRoles) {
            this.allowedRoles = Optional.ofNullable(allowedRoles).orElseGet(ArrayList::new);
        }
    }

    public JwtRoleFilterFactory() {
        super(Config.class);
    }

    @Override
    public GatewayFilter apply(Config config) {

        Set<String> allowed = config.allowedRoles.stream()
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());

        log.debug("Role filter allowed roles: {}", allowed);

        return (exchange, chain) -> {

            String header = exchange.getRequest().getHeaders()
                    .getFirst(JwtGlobalAuthenticationFilter.HEADER_ROLES);

            log.debug("Received X-User-Roles header: {}", header);

            if (header == null || header.isBlank()) {
                log.error("Role header missing.");
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                return exchange.getResponse().setComplete();
            }

            Set<String> userRoles = Arrays.stream(header.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .collect(Collectors.toSet());

            log.debug("User roles from header: {}", userRoles);

            boolean allowedAccess = userRoles.stream().anyMatch(allowed::contains);

            if (!allowedAccess) {
                log.error("Access denied! User roles={} | Required roles={}", userRoles, allowed);
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                return exchange.getResponse().setComplete();
            }

            log.debug("Role allowed — proceeding forward.");

            return chain.filter(exchange);
        };
    }
}
