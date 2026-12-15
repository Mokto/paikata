package com.example

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.servlet.http.Cookie
import org.apache.http.conn.ssl.NoopHostnameVerifier
import org.springframework.security.config.annotation.web.builders.HttpSecurity

class Security {
    fun digest(data: ByteArray): ByteArray {
        // ruleid: jvm-weak-hash
        val legacy = MessageDigest.getInstance("SHA-1").digest(data)
        // ok: jvm-weak-hash
        return MessageDigest.getInstance("SHA-512").digest(legacy)
    }

    fun cipher(): Cipher {
        // ruleid: jvm-weak-cipher
        val ecb = Cipher.getInstance("AES/ECB/PKCS5Padding")
        // ok: jvm-weak-cipher
        return Cipher.getInstance("AES/GCM/NoPadding").also { ecb.blockSize }
    }

    fun configure(http: HttpSecurity) {
        // ruleid: spring-csrf-disabled
        http.csrf().disable()
    }

    fun cookie(): Cookie {
        val cookie = Cookie("sid", "value")
        // ruleid: jvm-cookie-insecure
        cookie.setSecure(false)
        // ok: jvm-cookie-insecure
        cookie.setHttpOnly(true)
        return cookie
    }

    // ruleid: jvm-trust-all-certificates
    val verifier = NoopHostnameVerifier.INSTANCE
}
