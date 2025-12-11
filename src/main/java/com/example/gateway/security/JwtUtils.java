package com.example.gateway.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Collections;
import java.util.stream.Collectors;

@Component
public class JwtUtils {

    private static final Logger log = LoggerFactory.getLogger(JwtUtils.class);

    private final Key key;

    public JwtUtils(@Value("${jwt.secret}") String base64Secret) {
        log.info("Initializing JwtUtils...");
        byte[] decoded = Base64.getDecoder().decode(base64Secret);
        this.key = Keys.hmacShaKeyFor(decoded);
        log.info("JWT secret decoded successfully.");
    }

    private Claims parseClaims(String token) {
        log.debug("Parsing claims for token: {}", token);
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public String getUsername(String token) {
        String username = parseClaims(token).getSubject();
        log.debug("Extracted username from token: {}", username);
        return username;
    }

    public List<String> getRoles(String token) {
        Claims claims = parseClaims(token);
        log.debug("Claims parsed: {}", claims);

        Object rolesObj = claims.get("roles");

        if (rolesObj instanceof List<?>) {
            List<String> roles = ((List<?>) rolesObj).stream()
                .map(Object::toString)
                .collect(Collectors.toList());
            log.debug("Extracted roles from token: {}", roles);
            return roles;
        }

        log.warn("No roles found in token");
        return Collections.emptyList();
    }

    public boolean isValid(String token) {
        log.debug("Validating token...");

        try {
            Claims claims = parseClaims(token);
            Date expiration = claims.getExpiration();
            log.debug("Token expiration time: {}", expiration);

            if (expiration == null || expiration.before(new Date())) {
                log.error("Token expired!");
                return false;
            }

            log.debug("Token valid. Expiration: {}", expiration);
            return true;

        } catch (ExpiredJwtException e) {
            log.error("Token expired!", e);
            return false;
        } catch (JwtException e) {
            log.error("Invalid JWT token!", e);
            return false;
        } catch (Exception e) {
            log.error("Token validation error", e);
            return false;
        }
    }
}
