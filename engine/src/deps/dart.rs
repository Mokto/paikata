use super::{Package, native};
use crate::scanners::osv;

/// The packages, and whether they all come from a registry or the SDK.
pub(super) fn parse(text: &str, limit: usize) -> Option<(Vec<Package>, bool)> {
    for (i, line) in text.lines().enumerate() {
        if i >= 100_000 || line.len() > 8192 || line.chars().any(char::is_control) {
            return None;
        }
        if !line.trim_start().starts_with('#')
            && (line.contains(['#', '\\', '[', ']', '{', '}']) || line.starts_with("---"))
        {
            return None;
        }
    }
    let data = osv::yaml(text)?;
    if data
        .as_object()?
        .keys()
        .any(|k| !matches!(k.as_str(), "packages" | "sdks"))
    {
        return None;
    }
    if let Some(sdks) = data.get("sdks") {
        for (name, value) in sdks.as_object()? {
            if !native::plain(name) || value.as_str()?.contains(": ") {
                return None;
            }
        }
    }
    let entries = data["packages"].as_object()?;
    if entries.len() > limit {
        return None;
    }
    let mut packages = Vec::with_capacity(entries.len());
    let mut shared = true;
    for (name, pkg) in entries {
        if !native::plain(name) || pkg.as_object()?.len() != 4 {
            return None;
        }
        let relation = match pkg["dependency"].as_str()? {
            "direct main" | "direct dev" => Some("direct"),
            "transitive" => Some("indirect"),
            "direct overridden" => None,
            _ => return None,
        };
        let desc = &pkg["description"];
        match pkg["source"].as_str()? {
            "sdk" if matches!(desc.as_str()?, "flutter" | "dart") => (),
            "hosted" if desc == name => (),
            "git" | "path"
                if desc.as_object()?.iter().all(|(key, value)| {
                    matches!(
                        key.as_str(),
                        "path" | "ref" | "resolved-ref" | "url" | "relative"
                    ) && value.is_string()
                }) =>
            {
                shared = false;
            }
            "hosted" => {
                let fields = desc.as_object()?;
                if desc["name"].as_str()? != name
                    || !matches!(
                        desc["url"].as_str()?,
                        "https://pub.dev" | "https://pub.dartlang.org"
                    )
                    || fields
                        .keys()
                        .any(|k| !matches!(k.as_str(), "name" | "url" | "sha256"))
                {
                    return None;
                }
                if let Some(hash) = fields.get("sha256") {
                    let hash = hash.as_str()?;
                    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                }
            }
            _ => return None,
        }
        packages.push(native::package(
            "pub",
            name,
            pkg["version"].as_str()?,
            relation,
            vec![],
        )?);
    }
    Some((packages, shared))
}

#[test]
fn flutter_sdk_and_hosted_packages_preserve_versions_without_guessing_edges() {
    let text = r#"packages:
  flutter:
    dependency: "direct dev"
    description: flutter
    source: sdk
    version: "0.0.0"
  archive:
    dependency: transitive
    description:
      name: archive
      url: "https://pub.dev"
    source: hosted
    version: "3.3.7+1"
sdks:
  flutter: ">=3.0.0"
"#;
    let (packages, shared) = parse(text, 2).unwrap();
    assert!(shared);
    let git = text
        .replace("source: hosted", "source: git")
        .replace("      name: archive\n", "      resolved-ref: abc\n");
    let (forked, shared) = parse(&git, 2).unwrap();
    assert!(!shared);
    assert_eq!(forked.len(), 2);
    let pkg = |name| {
        packages
            .iter()
            .find(|p| p.metadata["Name"] == name)
            .unwrap()
    };
    assert_eq!(pkg("flutter").relationship.as_deref(), Some("direct"));
    assert_eq!(pkg("flutter").metadata["Version"], "0.0.0");
    assert_eq!(pkg("archive").relationship.as_deref(), Some("indirect"));
    assert_eq!(
        pkg("archive").metadata["Identifier"]["PURL"],
        "pkg:pub/archive@3.3.7%2B1"
    );
    assert!(!pkg("archive").metadata.contains_key("DependsOn"));
    assert!(parse(text, 1).is_none());
    for bad in [
        text.replace("hosted", "path"),
        text.replace("hosted", "git"),
        text.replace("url:", "resolved-ref: abc\n      url:"),
        text.replace("pub.dev", "private.example"),
        text.replace("name: archive", "name: other"),
        text.replace("version:", "version: 1.0.0\n    version:"),
        text.replace("sdks:", "sdks: [bad]"),
        text.replace("sdk\n", "sdk\0\n"),
    ] {
        assert!(parse(&bad, 2).is_none());
    }
}
