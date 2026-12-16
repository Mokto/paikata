use crate::scanners::providers::{Match, Tool};
use std::{path::Path, time::Instant};

pub(crate) struct Sql;

pub(super) const SQL: &str = "python-sql-injection";

const SINKS: &[&str] = &[
    "execute",
    "executemany",
    "executescript",
    "exec_driver_sql",
    "raw",
    "RawSQL",
    "text",
    "read_sql",
    "read_sql_query",
    "extra",
];

impl crate::scanners::providers::Provider for Sql {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }

    fn policies(&self) -> &'static [&'static str] {
        &[SQL]
    }

    fn selects(&self, path: &Path) -> bool {
        // Opengrep also selects extensionless scripts by shebang.
        path.extension()
            .is_none_or(|e| e.eq_ignore_ascii_case("py") || e.eq_ignore_ascii_case("pyi"))
    }

    fn analyse(&self, _: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        let src = std::str::from_utf8(src).ok()?;
        if !SINKS.iter().any(|word| src.contains(word)) {
            return Some(Vec::new());
        }
        if src.contains('\0') || Instant::now() >= deadline {
            return None;
        }
        let tree = crate::parsers::tree(src, "py", deadline).ok()?;
        let mut nodes = vec![tree.root_node()];
        while let Some(node) = nodes.pop() {
            if node.kind() == "identifier" && SINKS.contains(&&src[node.byte_range()]) {
                // Opengrep resolves aliased imports and parenthesized callees, not just direct calls.
                let parent = node.parent()?;
                let context = if parent.kind() == "attribute" {
                    parent.parent()?
                } else {
                    parent
                };
                if matches!(
                    context.kind(),
                    "dotted_name" | "parenthesized_expression" | "call"
                ) {
                    return None;
                }
            }
            nodes.extend(node.named_children(&mut node.walk()));
        }
        Some(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::providers::Provider;

    fn analyse(src: &str) -> Option<Vec<Match>> {
        Sql.analyse(
            Path::new("app.py"),
            src.as_bytes(),
            Instant::now() + std::time::Duration::from_secs(5),
        )
    }

    #[test]
    fn possible_sql_sinks_stay_with_opengrep() {
        for src in [
            "cursor.execute(request.GET['q'])\n",
            "connection.executemany(sql, values)\n",
            "db.exec_driver_sql(sql)\n",
            "Model.objects.raw(sql)\n",
            "RawSQL(sql, ())\n",
            "sqlalchemy.text(sql)\n",
            "pandas.read_sql_query(sql, connection)\n",
            "query.extra(select={'value': sql})\n",
            "cursor.executescript(sql)\n",
            "pandas.read_sql(sql, conn)\n",
            "from sqlalchemy import text as statement\nstatement(sql)\n",
            "(cursor.execute)(sql)\n",
            "(text)(sql)\n",
            "from pandas import read_sql as read\nread(sql, conn)\n",
            "cursor.execute(request.GET['q']\n",
            "def broken(:\n    pass # text\n",
        ] {
            assert_eq!(analyse(src), None, "{src}");
        }
        for src in [
            "value = request.GET['q']\n",
            "draw(value)\n",
            "text = 'cursor.execute(sql)'\n",
            "# query.extra(where=value)\n",
        ] {
            assert_eq!(analyse(src), Some(Vec::new()), "{src}");
        }
    }
}
