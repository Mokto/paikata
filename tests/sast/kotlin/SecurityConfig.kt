package com.example

import io.ktor.http.Cookie
import io.ktor.server.application.ApplicationCall
import okhttp3.OkHttpClient
import org.apache.http.conn.ssl.DefaultHostnameVerifier
import org.apache.http.conn.ssl.NoopHostnameVerifier
import org.springframework.context.annotation.Bean
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.web.SecurityFilterChain
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.X509TrustManager

class SecurityConfig {
    @Bean
    fun filterChain(http: HttpSecurity): SecurityFilterChain {
        http {
            authorizeHttpRequests { authorize(anyRequest, authenticated) }
            csrf {
                // ruleid: kotlin-spring-csrf-disabled
                disable()
            }
        }
        return http.build()
    }

    @Bean
    fun apiChain(http: HttpSecurity): SecurityFilterChain =
        // ruleid: spring-csrf-disabled
        http.csrf { it.disable() }.build()

    @Bean
    fun browserChain(http: HttpSecurity): SecurityFilterChain {
        http {
            // ok: kotlin-spring-csrf-disabled
            csrf { ignoringRequestMatchers("/webhooks/**") }
        }
        return http.build()
    }
}

object InsecureTrust : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}

    // ruleid: kotlin-trust-all-certificates
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

object PinnedTrust : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}

    // ok: kotlin-trust-all-certificates
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        require(chain.first().subjectX500Principal.name == "CN=api.example.com")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

fun clients() {
    // ruleid: jvm-trust-all-certificates
    HttpsURLConnection.setDefaultHostnameVerifier(HostnameVerifier { _, _ -> true })
    // ruleid: jvm-trust-all-certificates
    OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()
    // ok: jvm-trust-all-certificates
    OkHttpClient.Builder().hostnameVerifier { host, _ -> host == "api.example.com" }.build()
    // ok: jvm-trust-all-certificates
    listOf("b", "a").sortedWith { _, _ -> true.compareTo(false) }
    // ok: jvm-trust-all-certificates
    mapOf("a" to "b").filter { key, _ -> key.equals("A", ignoreCase = true) }
    // ruleid: kotlin-trust-all-certificates
    val apache = NoopHostnameVerifier()
    // ok: kotlin-trust-all-certificates
    val strict = DefaultHostnameVerifier()
    println("$apache $strict")
}

fun cookies(call: ApplicationCall, servletCookie: javax.servlet.http.Cookie) {
    // ruleid: kotlin-cookie-insecure
    servletCookie.secure = false
    // ruleid: kotlin-cookie-insecure
    servletCookie.isHttpOnly = false
    // ok: kotlin-cookie-insecure
    servletCookie.secure = true
    // ruleid: kotlin-cookie-insecure
    call.response.cookies.append(Cookie("sid", "value", httpOnly = false))
    // ok: kotlin-cookie-insecure
    call.response.cookies.append(Cookie("sid", "value", secure = true, httpOnly = true))
}
