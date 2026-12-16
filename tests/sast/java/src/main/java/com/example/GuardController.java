package com.example;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class GuardController {
    private static final Set<String> SORT_COLUMNS = Set.of("name", "created_at");
    private static final Path REPORTS = Paths.get("/srv/reports");
    private final JdbcTemplate jdbcTemplate;

    public GuardController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/sorted")
    public List<Map<String, Object>> sorted(@RequestParam String sort, @RequestParam String dir) {
        if (!SORT_COLUMNS.contains(sort)) {
            throw new IllegalArgumentException("bad sort");
        }
        // ok: java-sql-injection
        List<Map<String, Object>> rows = jdbcTemplate.queryForList("SELECT * FROM users ORDER BY " + sort);
        if (!SORT_COLUMNS.contains(dir)) {
            System.out.println("unknown direction");
        }
        // ruleid: java-sql-injection
        rows.addAll(jdbcTemplate.queryForList("SELECT * FROM users ORDER BY name " + dir));
        return rows;
    }

    @GetMapping("/reports")
    public byte[] report(@RequestParam String name) throws IOException {
        // ok: java-path-traversal
        Path file = REPORTS.resolve(name).normalize();
        if (!file.startsWith(REPORTS)) {
            throw new SecurityException("outside reports");
        }
        // ok: java-path-traversal
        return Files.readAllBytes(file);
    }

    @GetMapping("/drafts")
    public byte[] draft(@RequestParam String name) throws IOException {
        // ruleid: java-path-traversal
        Path file = REPORTS.resolve(name);
        if (!file.startsWith(REPORTS)) {
            throw new SecurityException("outside reports");
        }
        return Files.readAllBytes(file);
    }

    @GetMapping("/archive")
    public byte[] archive(@RequestParam String name) throws IOException {
        // ok: java-path-traversal
        File file = new File("/srv/archive", name);
        if (!file.getCanonicalPath().startsWith("/srv/archive/")) {
            return new byte[0];
        }
        // ok: java-path-traversal
        return Files.readAllBytes(file.toPath());
    }
}
