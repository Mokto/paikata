package com.example;

import java.io.File;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
public class UserController {
    private final JdbcTemplate jdbcTemplate;
    private final EntityManager em;
    private final RestTemplate rest = new RestTemplate();

    public UserController(JdbcTemplate jdbcTemplate, EntityManager em) {
        this.jdbcTemplate = jdbcTemplate;
        this.em = em;
    }

    @GetMapping("/users")
    public List<Map<String, Object>> search(@RequestParam("name") String name, @RequestParam int limit) {
        // ruleid: java-sql-injection
        List<Map<String, Object>> rows = jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
        // ok: java-sql-injection
        List<Map<String, Object>> safe = jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
        // Concatenated SQL is a source on its own, so a validated int parameter is still reported.
        // todook: java-sql-injection
        List<Map<String, Object>> paged = jdbcTemplate.queryForList("SELECT * FROM users LIMIT " + limit);
        rows.addAll(safe);
        rows.addAll(paged);
        return rows;
    }

    @GetMapping("/orders/{owner}")
    public Object orders(@PathVariable String owner) {
        // ruleid: java-sql-injection
        return em.createQuery("SELECT o FROM Order o WHERE o.owner = '" + owner + "'").getResultList();
    }

    @GetMapping("/orders-safe/{owner}")
    public Object ordersSafe(@PathVariable String owner) {
        // ok: java-sql-injection
        return em.createQuery("SELECT o FROM Order o WHERE o.owner = :owner").setParameter("owner", owner).getResultList();
    }

    @PostMapping("/convert")
    public String convert(@RequestBody String file) throws Exception {
        // ruleid: java-command-injection
        Process p = Runtime.getRuntime().exec("convert " + file + " out.png");
        // ruleid: java-command-injection
        new ProcessBuilder("sh", "-c", "gzip " + file).start();
        // ok: java-command-injection
        new ProcessBuilder("gzip", "--keep", "upload.bin").start();
        return String.valueOf(p.waitFor());
    }

    @GetMapping("/files")
    public byte[] file(@RequestParam String path) throws Exception {
        // ruleid: java-path-traversal
        return Files.readAllBytes(Paths.get("/srv/files", path));
    }

    @GetMapping("/files-safe")
    public byte[] fileSafe(@RequestParam String path) throws Exception {
        // ok: java-path-traversal
        return Files.readAllBytes(Paths.get("/srv/files").resolve(Paths.get(path).getFileName()));
    }

    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        // ruleid: java-ssrf
        String body = rest.getForObject(url, String.class);
        // ok: java-ssrf
        String item = rest.getForObject("https://api.example.invalid/items/" + url, String.class);
        return body + item;
    }

    @GetMapping("/go")
    public String go(@RequestParam String next) {
        // ruleid: java-open-redirect
        return "redirect:" + next;
    }

    @GetMapping("/home")
    public String home() {
        // ok: java-open-redirect
        return "redirect:/dashboard";
    }
}
