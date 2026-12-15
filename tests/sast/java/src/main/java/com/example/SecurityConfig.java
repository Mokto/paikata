package com.example;

import com.auth0.jwt.algorithms.Algorithm;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.X509TrustManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.web.bind.annotation.CrossOrigin;

@CrossOrigin(origins = "https://app.example.invalid")
public class SecurityConfig {
    void configure(HttpSecurity http) throws Exception {
        // ruleid: spring-csrf-disabled
        http.csrf().disable();
        // ok: spring-csrf-disabled
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/**"));
        // ruleid: spring-csrf-disabled
        http.csrf(csrf -> csrf.disable());
    }

    // ruleid: jvm-hardcoded-jwt-secret
    Algorithm algorithm = Algorithm.HMAC256("change-me-signing-key");
    // ok: jvm-hardcoded-jwt-secret
    Algorithm fromEnv = Algorithm.HMAC256(System.getenv("JWT_SECRET"));
    // ruleid: jvm-jwt-none-algorithm
    Algorithm unsigned = Algorithm.none();
    // ok: jvm-jwt-none-algorithm
    Algorithm signed = Algorithm.HMAC512(System.getenv("JWT_SECRET"));

    // ruleid: jvm-trust-all-certificates
    HostnameVerifier anyHost = (hostname, session) -> true;
    // ok: jvm-trust-all-certificates
    HostnameVerifier strict = (hostname, session) -> hostname.equals("api.example.invalid");
    // ok: jvm-trust-all-certificates
    java.util.function.BiPredicate<String, String> sameHost = (a, b) -> a.regionMatches(true, 0, b, 0, 3);

    X509TrustManager trustAll = new X509TrustManager() {
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String type) {}
        // ruleid: jvm-trust-all-certificates
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String type) {}
        public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
    };

    // ruleid: spring-cors-any-origin-credentials
    @CrossOrigin(originPatterns = "*", allowCredentials = "true")
    void open() {}

    // ok: spring-cors-any-origin-credentials
    @CrossOrigin(origins = "https://app.example.invalid", allowCredentials = "true")
    void trusted() {}
}
