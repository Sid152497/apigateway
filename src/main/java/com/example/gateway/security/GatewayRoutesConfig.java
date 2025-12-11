package com.example.gateway.security;

import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;

@Configuration
public class GatewayRoutesConfig {

    private final JwtRoleFilterFactory roleFilter;

    public GatewayRoutesConfig(JwtRoleFilterFactory roleFilter) {
        this.roleFilter = roleFilter;
    }

    @Bean
    public RouteLocator routes(RouteLocatorBuilder builder) {
        return builder.routes()

                /* -------------------------------------------
                 * 🔐 AUTH SERVICE ROUTING (NO ROLE PROTECTION)
                 * Handles: Login, Token Generation
                 * ------------------------------------------- */
                .route("auth-service", r -> r
                        .path("/auth/**")
                        .uri("lb://AuthService")
                )

                /* -------------------------------------------
                 * 🧑‍🌾 FARMER REGISTER (Only ROLE_FARMER allowed)
                 * URL: /farmer/register
                 * ------------------------------------------- */
                .route("farmer-register", r -> r
                        .path("/farmer/register")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_FARMER")
                                ))
                        ))
                        .uri("lb://FarmerService")
                )

                /* -------------------------------------------
                 * 📋 FARMER LIST (Visible to Admin, User, Farmer)
                 * URL: /farmer/list
                 * ------------------------------------------- */
                .route("farmer-list", r -> r
                        .path("/farmer/list")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_ADMIN","ROLE_USER","ROLE_FARMER")
                                ))
                        ))
                        .uri("lb://FarmerService")
                )

                /* -------------------------------------------
                 * 🛠️ FARMER ADMIN CRUD (PUT + DELETE only)
                 * Only ROLE_ADMIN can update or delete
                 * URL: /farmer/**
                 * ------------------------------------------- */
                .route("farmer-admin-crud", r -> r
                        .path("/farmer/**")
                        .and()
                        .method("PUT", "DELETE")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_ADMIN")
                                ))
                        ))
                        .uri("lb://FarmerService")
                )

                /* -------------------------------------------
                 * 🌾 CROP BOOKING START
                 * All routing for crop booking service below
                 * ------------------------------------------- */


                /* -------------------------------------------
                 * 🌱 CREATE BOOKING
                 * POST /api/crop-booking
                 * Allowed: ROLE_USER
                 * ------------------------------------------- */
                .route("crop-booking-create", r -> r
                        .path("/api/crop-booking/savebookingdata")
                        .and()
                        .method("POST")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_USER")
                                ))
                        ))
                        .uri("lb://CropBooking")
                )

                /* -------------------------------------------
                 * 📄 GET ALL BOOKINGS
                 * GET /api/crop-booking
                 * Allowed: ROLE_ADMIN, ROLE_USER
                 * ------------------------------------------- */
                .route("crop-booking-get-all", r -> r
                        .path("/api/crop-booking/getallbookingdata")
                        .and()
                        .method("GET")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_ADMIN", "ROLE_USER")
                                ))
                        ))
                        .uri("lb://CropBooking")
                )

                /* -------------------------------------------
                 * 🧑‍🌾 GET BOOKINGS BY AADHAAR
                 * GET /api/crop-booking/farmer/{aadhaar}
                 * Allowed: ROLE_ADMIN, ROLE_FARMER
                 * ------------------------------------------- */
                .route("crop-booking-get-by-aadhaar", r -> r
                        .path("/api/crop-booking/farmer/**")
                        .and()
                        .method("GET")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_ADMIN", "ROLE_FARMER")
                                ))
                        ))
                        .uri("lb://CropBooking")
                )

                /* -------------------------------------------
                 * ✏️ UPDATE BOOKING
                 * PUT /api/crop-booking/{id}
                 * Allowed: ROLE_ADMIN
                 * ------------------------------------------- */
                .route("crop-booking-update", r -> r
                        .path("/api/crop-booking/**")
                        .and()
                        .method("PUT")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_ADMIN")
                                ))
                        ))
                        .uri("lb://CropBooking")
                )

                /* -------------------------------------------
                 * ❌ DELETE BOOKING
                 * DELETE /api/crop-booking/{id}
                 * Allowed: ROLE_ADMIN
                 * ------------------------------------------- */
                .route("crop-booking-delete", r -> r
                        .path("/api/crop-booking/**")
                        .and()
                        .method("DELETE")
                        .filters(f -> f.filter(
                                roleFilter.apply(c -> c.setAllowedRoles(
                                        List.of("ROLE_ADMIN")
                                ))
                        ))
                        .uri("lb://CropBooking")
                )

                /* -------------------------------------------
                 * 🌾 CROP BOOKING END
                 * ------------------------------------------- */

                .build();
    }

}
