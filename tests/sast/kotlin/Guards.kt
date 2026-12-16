package com.example

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

private val SORT_COLUMNS = setOf("name", "created_at")
private val REPORTS = Paths.get("/srv/reports")

@RestController
class GuardController(private val jdbc: JdbcTemplate) {
    @GetMapping("/sorted")
    fun sorted(@RequestParam sort: String, @RequestParam dir: String): Any {
        require(sort in SORT_COLUMNS)
        // ok: kotlin-sql-injection
        val rows = jdbc.queryForList("SELECT * FROM users ORDER BY $sort")
        if (dir !in SORT_COLUMNS) {
            println("unknown direction")
        }
        // ruleid: kotlin-sql-injection
        jdbc.queryForList("SELECT * FROM users ORDER BY name $dir")
        return rows
    }

    @GetMapping("/reports")
    fun report(@RequestParam name: String): ByteArray {
        // ok: kotlin-path-traversal
        val file = REPORTS.resolve(name).normalize()
        if (!file.startsWith(REPORTS)) {
            throw SecurityException("outside reports")
        }
        // ok: kotlin-path-traversal
        return Files.readAllBytes(file)
    }

    @GetMapping("/drafts")
    fun draft(@RequestParam name: String): ByteArray {
        // ruleid: kotlin-path-traversal
        val file = File("/srv/reports", name)
        if (!file.path.startsWith("/srv/reports")) return ByteArray(0)
        return file.readBytes()
    }

    @GetMapping("/archive")
    fun archive(@RequestParam name: String): ByteArray {
        // ok: kotlin-path-traversal
        val file = File("/srv/archive", name)
        if (!file.canonicalPath.startsWith("/srv/archive/")) return ByteArray(0)
        // ok: kotlin-path-traversal
        return file.readBytes()
    }
}
