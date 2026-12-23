//! Source parsing shared by native scanners and reachability. Language modules own grammars and
//! repairs; `syntax` holds the tree walk and byte-preserving recovery shared between them.
pub(crate) mod csharp;
pub(crate) mod go;
pub(crate) mod js;
pub(crate) mod perl;
pub(crate) mod php;
pub(crate) mod py;
pub(crate) mod rust;
pub(crate) mod scala;
mod syntax;
pub(crate) mod ts;

pub(crate) use syntax::{Usage, import_call, overloads, parse, repaired, tree};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn every_source_language_parses_through_its_own_module() {
        let cases = [
            ("js", "const value = require('x');\n"),
            ("jsx", "const value = <div className='x'>text</div>;\n"),
            ("cjs", "module.exports = require('x');\n"),
            ("mjs", "import value from 'x'; export default value;\n"),
            (
                "ts",
                "interface X { value: string }\nconst x: X = { value: 'x' };\n",
            ),
            (
                "tsx",
                "type X = { value: string };\nconst x = <div>{'x'}</div>;\n",
            ),
            ("cts", "const value: string = require('x');\n"),
            (
                "mts",
                "import value from 'x'; export default value as string;\n",
            ),
            ("py", "from package import function\nfunction(value)\n"),
            (
                "go",
                "package main\nimport \"example.com/x\"\nfunc main() { x.Call() }\n",
            ),
            ("rs", "use package::function;\nfn main() { function(); }\n"),
            ("php", "<?php\nuse Package\\Thing;\nnew Thing();\n"),
        ];
        let deadline = Instant::now() + Duration::from_secs(30);
        for (ext, src) in cases {
            let tree =
                syntax::repaired(src, ext, deadline).unwrap_or_else(|e| panic!("{ext}: {e}"));
            assert!(!tree.root_node().has_error(), "{ext}");
        }
    }

    #[test]
    fn language_repairs_keep_source_offsets() {
        let deadline = Instant::now() + Duration::from_secs(30);
        let ts = "export interface X {\n  <T>(value: T): T\n  <T>(value: T, other: true): T\n}\n";
        let parsed = ts::repair(ts, "ts", deadline).unwrap();
        assert!(!parsed.root_node().has_error());
        assert_eq!(parsed.root_node().utf8_text(ts.as_bytes()).unwrap(), ts);

        let go = "package p\nvar x = new(\"value\")\n";
        let repaired = go::repair(go, deadline).unwrap();
        assert_eq!(repaired.len(), go.len());
        assert!(
            !tree(&repaired, "go", deadline)
                .unwrap()
                .root_node()
                .has_error()
        );
    }

    #[test]
    fn perl_uses_the_same_deadline_contract() {
        let deadline = Instant::now() + Duration::from_secs(30);
        let tree = perl::parse("my $value = shift;\nprint $value;\n", deadline).unwrap();
        assert!(!tree.root_node().has_error());
        let large = "print 'x';\n".repeat(10_000);
        assert!(perl::parse(&large, Instant::now()).is_err());
    }
}
