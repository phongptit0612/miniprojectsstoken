package com.example.base_spring_boot.controllers;

import com.example.base_spring_boot.models.dtos.req.LoginReq;
import com.example.base_spring_boot.models.dtos.req.RegisterReq;
import com.example.base_spring_boot.models.dtos.req.TokenRefreshRequest;
import com.example.base_spring_boot.models.dtos.res.TokenRefreshResponse;
import com.example.base_spring_boot.models.dtos.wrapper.DataRes;
import com.example.base_spring_boot.models.entities.RefreshToken;
import com.example.base_spring_boot.models.services.IAuthService;
import com.example.base_spring_boot.models.services.IRefreshTokenService;
import com.example.base_spring_boot.security.jwt.JwtUtils;
import com.example.base_spring_boot.security.principal.MyUserDetails;
import com.example.base_spring_boot.exceptions.TokenRefreshException;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {
    private final IAuthService authService;
    private final IRefreshTokenService refreshTokenService;
    private final JwtUtils jwtUtils;

    @PostMapping("/login")
    public ResponseEntity<?> handleLogin(@Valid @RequestBody LoginReq req) {
        return ResponseEntity.status(HttpStatus.OK).body(
                DataRes.builder()
                        .status(HttpStatus.OK)
                        .code(200)
                        .data(authService.login(req))
                        .build()
        );
    }

    @PostMapping("/register")
    public ResponseEntity<?> handleRegister(@Valid @RequestBody RegisterReq req) {
        authService.register(req);
        return ResponseEntity.status(HttpStatus.CREATED).body(
                DataRes.builder()
                        .status(HttpStatus.CREATED)
                        .code(201)
                        .data("Register successfully")
                        .build()
        );
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<?> handleRefreshToken(@Valid @RequestBody TokenRefreshRequest req) {
        String requestRefreshToken = req.getRefreshToken();

        return refreshTokenService.findByToken(requestRefreshToken)
                .map(refreshTokenService::verifyExpiration)
                .map(RefreshToken::getUser)
                .map(user -> {
                    String accessToken = jwtUtils.generateToken(user.getUsername());
                    TokenRefreshResponse res = new TokenRefreshResponse(accessToken, requestRefreshToken);
                    return ResponseEntity.status(HttpStatus.OK).body(
                            DataRes.builder()
                                    .status(HttpStatus.OK)
                                    .code(200)
                                    .data(res)
                                    .build()
                    );
                })
                .orElseThrow(() -> new TokenRefreshException(requestRefreshToken, "Refresh token is not in database!"));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> handleLogout() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof MyUserDetails userDetails) {

            // Xóa Refresh token tương ứng với User ID để cắt phiên đăng nhập dài hạn
            refreshTokenService.revokeByUserId(userDetails.getId());
            SecurityContextHolder.clearContext(); // Dọn dẹp Security Context

            return ResponseEntity.status(HttpStatus.OK).body(
                    DataRes.builder()
                            .status(HttpStatus.OK)
                            .code(200)
                            .data("Logout and revoked session successfully!")
                            .build()
            );
        }
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(
                DataRes.builder()
                        .status(HttpStatus.BAD_REQUEST)
                        .code(400)
                        .data("Invalid logout request")
                        .build()
        );
    }
}