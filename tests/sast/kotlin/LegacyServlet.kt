package com.example

import java.beans.XMLDecoder
import java.io.ObjectInputStream
import java.sql.DriverManager
import javax.servlet.http.HttpServlet
import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import com.fasterxml.jackson.databind.ObjectMapper
import org.apache.commons.text.StringEscapeUtils

class LegacyServlet : HttpServlet() {
    override fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
        val account = request.getParameter("account")
        val connection = DriverManager.getConnection("jdbc:h2:mem:")
        val statement = connection.createStatement()
        // ruleid: kotlin-sql-injection
        statement.executeQuery("SELECT * FROM accounts WHERE id = " + account)

        val query = request.queryString
        // ruleid: kotlin-reflected-xss
        response.writer.println("<p>You searched for $query</p>")
        // ok: kotlin-reflected-xss
        response.writer.println("<p>Account ${StringEscapeUtils.escapeHtml4(account)}</p>")

        val back = request.getHeader("Referer")
        // ruleid: kotlin-open-redirect
        response.sendRedirect(back)
        // ok: kotlin-open-redirect
        response.sendRedirect("/accounts")
    }

    override fun doPost(request: HttpServletRequest, response: HttpServletResponse) {
        val input = ObjectInputStream(request.inputStream)
        // ruleid: kotlin-unsafe-deserialization
        val state = input.readObject()

        val filtered = ObjectInputStream(request.inputStream)
        filtered.setObjectInputFilter { info -> if (info.serialClass() == String::class.java) java.io.ObjectInputFilter.Status.ALLOWED else java.io.ObjectInputFilter.Status.REJECTED }
        // ok: kotlin-unsafe-deserialization
        val name = filtered.readObject()

        ObjectInputStream(request.inputStream).use {
            // ruleid: kotlin-unsafe-deserialization
            it.readObject()
        }

        XMLDecoder(request.inputStream).use { decoder ->
            // ruleid: kotlin-unsafe-deserialization
            decoder.readObject()
        }

        val mapper = ObjectMapper()
        // ruleid: kotlin-unsafe-deserialization
        mapper.activateDefaultTyping(mapper.polymorphicTypeValidator)
        // ok: kotlin-unsafe-deserialization
        mapper.readValue(request.inputStream, Map::class.java)
        println("$state $name")
    }

    fun parse(response: HttpServletResponse) {
        val factory = DocumentBuilderFactory.newInstance()
        // ruleid: kotlin-xml-external-entities
        factory.newDocumentBuilder()

        // ruleid: kotlin-xml-external-entities
        DocumentBuilderFactory.newInstance().newDocumentBuilder()

        val hardened = DocumentBuilderFactory.newInstance()
        hardened.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        // ok: kotlin-xml-external-entities
        hardened.newDocumentBuilder()

        val secure = DocumentBuilderFactory.newInstance()
        secure.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        // ok: kotlin-xml-external-entities
        secure.newDocumentBuilder()
        response.status = 204
    }
}
