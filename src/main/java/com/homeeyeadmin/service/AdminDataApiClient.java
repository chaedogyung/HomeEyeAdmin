package com.homeeyeadmin.service;

import com.homeeyeadmin.security.AdminSessionKeys;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

/**
 * HomeEyeAdmin BFF에서 내부 데이터 서버(HomeEyeData :8081)를 안전하게 호출하는 클라이언트입니다.
 * - 모든 요청에 {@code X-HomeEye-Internal-Secret} 헤더와 세션의 JWT Bearer 토큰을 서버 측에서 직접 주입합니다.
 * - 액세스 토큰 만료(401) 시 세션의 리프레시 토큰으로 1회 자동 회전 갱신 후 재시도합니다.
 */
@Service
public class AdminDataApiClient {

    private final String baseUrl;
    private final String internalApiSecret;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public record ApiResult(int statusCode, String body) {
        public boolean isOk() {
            return statusCode >= 200 && statusCode < 300;
        }
    }

    public AdminDataApiClient(
            @Value("${homeeye.data-api.url}") String baseUrl,
            @Value("${homeeye.internal-api.secret:}") String internalApiSecret) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.internalApiSecret = internalApiSecret;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    public ApiResult postInternal(String path, Object payload) {
        return send("POST", path, null, payload, null);
    }

    public ApiResult callWithSession(HttpSession session, String method, String path, Object payload, String clientIp) {
        String jwt = getSessionString(session, AdminSessionKeys.JWT_TOKEN);
        if (jwt == null || jwt.isBlank()) {
            return new ApiResult(401, "{\"message\":\"관리자 로그인이 필요합니다.\"}");
        }

        ApiResult res = send(method, path, jwt, payload, clientIp);
        if (res.statusCode() == 401 && tryRefreshSessionToken(session, clientIp)) {
            String newJwt = getSessionString(session, AdminSessionKeys.JWT_TOKEN);
            res = send(method, path, newJwt, payload, clientIp);
        }
        return res;
    }

    public boolean isDataServerReachable() {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/support/notices"))
                    .timeout(Duration.ofSeconds(3))
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return response.statusCode() >= 200 && response.statusCode() < 500;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean tryRefreshSessionToken(HttpSession session, String clientIp) {
        String refreshToken = getSessionString(session, AdminSessionKeys.REFRESH_TOKEN);
        if (refreshToken == null || refreshToken.isBlank()) {
            return false;
        }
        ApiResult refreshed = send("POST", "/users/refresh", null,
                Map.of("refreshToken", refreshToken, "deviceId", "admin-console", "clientIp", clientIp != null ? clientIp : ""),
                clientIp);
        if (!refreshed.isOk()) {
            return false;
        }
        try {
            JsonNode json = objectMapper.readTree(refreshed.body());
            String newToken = json.hasNonNull("token") ? json.get("token").asString("") : "";
            String newRefresh = json.hasNonNull("refreshToken") ? json.get("refreshToken").asString("") : "";
            if (!newToken.isBlank()) {
                session.setAttribute(AdminSessionKeys.JWT_TOKEN, newToken);
                if (!newRefresh.isBlank()) {
                    session.setAttribute(AdminSessionKeys.REFRESH_TOKEN, newRefresh);
                }
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private ApiResult send(String method, String path, String jwtToken, Object payload, String clientIp) {
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + path))
                    .timeout(Duration.ofSeconds(10))
                    .header("Accept", "application/json");

            if (internalApiSecret != null && !internalApiSecret.isBlank()) {
                builder.header("X-HomeEye-Internal-Secret", internalApiSecret);
            }
            if (jwtToken != null && !jwtToken.isBlank()) {
                builder.header("Authorization", "Bearer " + jwtToken);
            }
            if (clientIp != null && !clientIp.isBlank()) {
                builder.header("X-Admin-Client-Ip", clientIp);
            }

            if ("GET".equalsIgnoreCase(method)) {
                builder.GET();
            } else if ("DELETE".equalsIgnoreCase(method)) {
                builder.DELETE();
            } else {
                String json = payload == null ? "{}" : objectMapper.writeValueAsString(payload);
                builder.header("Content-Type", "application/json; charset=UTF-8");
                builder.method(method.toUpperCase(), HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
            }

            HttpResponse<String> response = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new ApiResult(response.statusCode(), response.body() != null ? response.body() : "");
        } catch (Exception e) {
            return new ApiResult(503, "{\"message\":\"HomeEyeData 내부 서버에 연결할 수 없습니다.\"}");
        }
    }

    private static String getSessionString(HttpSession session, String key) {
        if (session == null) return null;
        Object val = session.getAttribute(key);
        return val instanceof String s ? s : null;
    }
}
