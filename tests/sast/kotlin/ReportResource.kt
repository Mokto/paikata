package com.example

import java.io.File
import java.io.FileInputStream
import java.net.URI
import javax.ws.rs.GET
import javax.ws.rs.Path
import javax.ws.rs.QueryParam
import javax.ws.rs.core.Response

@Path("/reports")
class ReportResource {
    @GET
    fun download(@QueryParam("name") name: String): Response {
        // ruleid: kotlin-path-traversal
        val stream = FileInputStream("/var/reports/$name")
        return Response.ok(stream).build()
    }

    @GET
    @Path("/archive")
    fun archive(@QueryParam("id") id: Long): Response {
        // ok: kotlin-path-traversal
        val stream = FileInputStream(File("/var/reports", "$id.zip"))
        return Response.ok(stream).build()
    }

    @GET
    @Path("/continue")
    fun next(@QueryParam("next") next: String): Response {
        // ruleid: kotlin-ssrf
        val location = URI.create(next)
        return Response.ok(location.toString()).build()
    }
}
