package com.example.gateway.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.CorsConfiguration;

import java.util.List;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {

        return http
                // 🔥 Gateway should NOT use CSRF
                .csrf(ServerHttpSecurity.CsrfSpec::disable)

                // 🔥 CORS allowed for UI (Vite React)
                .cors(cors -> cors.configurationSource(request -> {
                    CorsConfiguration config = new CorsConfiguration();
                    config.setAllowedOrigins(List.of("http://localhost:5173"));
                    config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
                    config.setAllowedHeaders(List.of("*"));
                    config.setExposedHeaders(List.of("Authorization", "X-User-Name", "X-User-Roles"));
                    config.setAllowCredentials(true);
                    return config;
                }))

                // 🔥 DO NOT block requests here — Global Filter handles JWT
                .authorizeExchange(exchange -> exchange
                        .pathMatchers("/**").permitAll()
                )

                // 🔥 Anonymous user disabled (optional but recommended)
                .anonymous(ServerHttpSecurity.AnonymousSpec::disable)

                // 🔥 Disable default login mechanisms
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable)

                .build();
    }
}
