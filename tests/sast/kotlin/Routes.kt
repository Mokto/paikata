package com.example

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.http.ContentType
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.html.respondHtml
import io.ktor.server.request.receiveParameters
import io.ktor.server.response.respondFile
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.html.body
import kotlinx.html.p
import kotlinx.html.unsafe
import org.jetbrains.exposed.sql.transactions.TransactionManager
import org.jetbrains.exposed.sql.transactions.transaction
import java.io.File

fun Application.routes(httpClient: HttpClient) {
    routing {
        get("/orders") {
            val customer = call.parameters["customer"]
            transaction {
                // ruleid: kotlin-sql-injection
                exec("SELECT * FROM orders WHERE customer = '$customer'")
            }
        }

        get("/orders/{id}") {
            val id = call.parameters["id"]!!.toInt()
            transaction {
                // todook: kotlin-sql-injection
                TransactionManager.current().exec("SELECT * FROM orders WHERE id = $id")
            }
        }

        post("/convert") {
            val form = call.receiveParameters()
            val format = form["format"]
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("convert in.png out.$format")
        }

        get("/download") {
            val name = call.request.queryParameters["file"]!!
            // ruleid: kotlin-path-traversal
            call.respondFile(File("/srv/downloads"), name)
        }

        get("/download/{id}") {
            val id = call.parameters["id"]?.toIntOrNull() ?: 0
            // ok: kotlin-path-traversal
            call.respondFile(File("/srv/downloads"), "report-$id.pdf")
        }

        get("/preview") {
            val target = call.request.queryParameters["url"]!!
            // ruleid: kotlin-ssrf
            call.respondText(httpClient.get(target).toString())
        }

        get("/login") {
            val next = call.request.queryParameters["next"] ?: "/"
            // ruleid: kotlin-open-redirect
            call.respondRedirect(next)
        }

        get("/start") {
            val step = call.parameters["step"]
            // ok: kotlin-open-redirect
            call.respondRedirect("/wizard/$step")
        }

        get("/page/{n}") {
            val n = (call.parameters["n"]?.toIntOrNull() ?: 1).coerceAtLeast(1)
            // ok: kotlin-open-redirect
            call.respondRedirect(if (n == 1) "/" else "https://cdn.example.com/page/$n")
        }

        get("/hello") {
            val name = call.request.queryParameters["name"]
            // ruleid: kotlin-reflected-xss
            call.respondText("<h1>Hello $name</h1>", ContentType.Text.Html)
        }

        get("/hello/plain") {
            val name = call.request.queryParameters["name"]
            // ok: kotlin-reflected-xss
            call.respondText("Hello $name", ContentType.Text.Plain)
        }

        get("/bio") {
            val bio = call.request.headers["X-Bio"]
            call.respondHtml {
                body {
                    // ok: kotlin-reflected-xss
                    p { +"Bio: $bio" }
                    unsafe {
                        // ruleid: kotlin-reflected-xss
                        +"<div>$bio</div>"
                    }
                }
            }
        }
    }
}
