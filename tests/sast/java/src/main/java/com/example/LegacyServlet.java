package com.example;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.PrintWriter;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.Statement;
import javax.crypto.Cipher;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.owasp.encoder.Encode;

public class LegacyServlet extends HttpServlet {
    private Connection connection;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        PrintWriter out = response.getWriter();
        // ruleid: java-reflected-xss
        out.println("<h1>Hello " + name + "</h1>");
        // ok: java-reflected-xss
        out.println("<h1>Hello " + Encode.forHtml(name) + "</h1>");
        // ruleid: java-reflected-xss
        response.getWriter().format("<p>%s</p>", name);
        // ruleid: java-path-traversal
        java.io.File upload = new java.io.File("/srv/uploads/" + request.getParameter("file"));
        // ok: java-path-traversal
        java.io.File fixed = new java.io.File("/srv/uploads/latest.bin");
        upload.deleteOnExit();
        fixed.deleteOnExit();
        try (Statement stmt = connection.createStatement()) {
            // ruleid: java-sql-injection
            stmt.executeQuery("SELECT * FROM accounts WHERE name = '" + name + "'");
        } catch (Exception e) {
            throw new IOException(e);
        }
        // ruleid: java-open-redirect
        response.sendRedirect(request.getParameter("next"));
        Cookie cookie = new Cookie("sid", "value");
        // ruleid: jvm-cookie-insecure
        cookie.setHttpOnly(false);
        // ok: jvm-cookie-insecure
        cookie.setSecure(true);
        response.addCookie(cookie);
    }

    Object restore(java.io.InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        // ruleid: java-unsafe-deserialization
        return ois.readObject();
    }

    Object restoreFiltered(java.io.InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(java.io.ObjectInputFilter.Config.createFilter("com.example.*;!*"));
        // ok: java-unsafe-deserialization
        return ois.readObject();
    }

    DocumentBuilder parser() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // ruleid: java-xml-external-entities
        return factory.newDocumentBuilder();
    }

    DocumentBuilder hardened() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        // ok: java-xml-external-entities
        return factory.newDocumentBuilder();
    }

    byte[] crypto(byte[] data) throws Exception {
        // ruleid: jvm-weak-hash
        byte[] md5 = MessageDigest.getInstance("MD5").digest(data);
        // ok: jvm-weak-hash
        byte[] sha = MessageDigest.getInstance("SHA-256").digest(data);
        // ruleid: jvm-weak-hash
        byte[] sha1 = java.security.MessageDigest.getInstance("SHA1").digest(data);
        // ruleid: jvm-weak-cipher
        Cipher ecb = Cipher.getInstance("AES");
        // ruleid: jvm-weak-cipher
        Cipher des = Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ok: jvm-weak-cipher
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        return new byte[] {md5[0], sha[0], sha1[0], (byte) ecb.getBlockSize(), (byte) des.getBlockSize(), (byte) gcm.getBlockSize()};
    }

    void local(String sql) throws Exception {
        try (Statement stmt = connection.createStatement()) {
            // ok: java-sql-injection
            stmt.execute(sql);
        }
    }
}
