package com.example

import javax.validation.Valid
import org.apache.http.client.methods.HttpGet
import org.apache.http.impl.client.CloseableHttpClient
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.client.RestTemplate
import org.springframework.web.servlet.view.RedirectView
import java.io.File
import java.net.URL
import java.nio.file.Paths
import javax.persistence.EntityManager

data class Search(val term: String)

@RestController
class UserController(
    private val jdbc: JdbcTemplate,
    private val em: EntityManager,
    private val restTemplate: RestTemplate,
    private val httpClient: CloseableHttpClient,
) {
    @GetMapping("/users")
    fun byName(@RequestParam name: String): List<Map<String, Any>> {
        // ruleid: kotlin-sql-injection
        return jdbc.queryForList("SELECT * FROM users WHERE name = '$name'")
    }

    @GetMapping("/users/sorted")
    fun sorted(@RequestParam("order") order: String) =
        // ruleid: kotlin-sql-injection
        jdbc.queryForList("SELECT id, name FROM users ORDER BY " + order)

    @PostMapping("/users/search")
    suspend fun search(@RequestBody search: Search): List<Any?> {
        val jpql = "SELECT u FROM User u WHERE u.name LIKE '%${search.term}%'"
        // ruleid: kotlin-sql-injection
        return em.createQuery(jpql).resultList
    }

    @PostMapping("/users/filter")
    fun filter(@Valid @RequestBody search: Search, @RequestParam(required = false) region: String?): List<Map<String, Any>> {
        val sql = """
            SELECT id, name FROM users
            WHERE region = '$region'
        """
        // ruleid: kotlin-sql-injection
        return jdbc.queryForList(sql)
    }

    @GetMapping("/users/remote")
    fun remote(@RequestParam url: String): Any {
        // ok: kotlin-sql-injection
        return httpClient.execute(HttpGet("https://api.example.com/users"))
    }

    @GetMapping("/users/safe")
    fun safeByName(@RequestParam name: String): List<Map<String, Any>> {
        // ok: kotlin-sql-injection
        return jdbc.queryForList("SELECT * FROM users WHERE name = ?", name)
    }

    @GetMapping("/users/count")
    fun count(@RequestParam limit: Int): Int {
        // ok: kotlin-sql-injection
        return jdbc.queryForObject("SELECT count(*) FROM users", Int::class.java)!! + limit
    }

    @GetMapping("/users/{id}")
    fun byId(@PathVariable id: String): Map<String, Any> {
        val sql = "SELECT * FROM users WHERE id = ?"
        // ok: kotlin-sql-injection
        return jdbc.queryForMap(sql, id.toLong())
    }

    @GetMapping("/ping")
    fun ping(@RequestParam host: String): Process {
        // ruleid: kotlin-command-injection
        return ProcessBuilder("ping", "-c", "1", host).start()
    }

    @GetMapping("/shell")
    fun shell(@RequestHeader("X-Cmd") cmd: String): Process =
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec(arrayOf("sh", "-c", cmd))

    @GetMapping("/uptime")
    fun uptime(@RequestParam verbose: Boolean): Process {
        // ok: kotlin-command-injection
        return ProcessBuilder("uptime").start()
    }

    @GetMapping("/files")
    fun read(@RequestParam path: String): String {
        // ruleid: kotlin-path-traversal
        return File("/srv/files", path).readText()
    }

    @GetMapping("/reports")
    fun report(@RequestParam name: String): ByteArray {
        val base = Paths.get("/srv/reports")
        // ruleid: kotlin-path-traversal
        return base.resolve(name).toFile().readBytes()
    }

    @GetMapping("/files/safe")
    fun readSafe(@RequestParam path: String): String {
        val name = File(path).name
        // ok: kotlin-path-traversal
        return File("/srv/files", name).readText()
    }

    @GetMapping("/fetch")
    fun fetch(@RequestParam url: String): String {
        // ruleid: kotlin-ssrf
        return URL(url).readText()
    }

    @GetMapping("/proxy")
    fun proxy(@RequestParam target: String): String? {
        // ruleid: kotlin-ssrf
        return restTemplate.getForObject(target, String::class.java)
    }

    @GetMapping("/weather")
    fun weather(@RequestParam city: String): String? {
        // ok: kotlin-ssrf
        return restTemplate.getForObject("https://api.example.com/weather?q=$city", String::class.java)
    }

    @GetMapping("/login/done")
    fun done(@RequestParam next: String): String {
        // ruleid: kotlin-open-redirect
        return "redirect:$next"
    }

    @GetMapping("/logout")
    fun logout(@RequestParam("to") to: String): RedirectView {
        // ruleid: kotlin-open-redirect
        return RedirectView(to)
    }

    @GetMapping("/home")
    fun home(@RequestParam tab: String): String {
        // ok: kotlin-open-redirect
        return "redirect:/dashboard?tab=$tab"
    }
}
