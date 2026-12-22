use super::{Package, native};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Object<'a>(
    #[serde(borrow, deserialize_with = "native::unique")] BTreeMap<String, &'a RawValue>,
);

impl<'a> Object<'a> {
    fn parse(text: &'a str, known: &[&str]) -> Option<Self> {
        let fields: Self = serde_json::from_str(text).ok()?;
        fields
            .0
            .keys()
            .all(|key| known.contains(&key.as_str()))
            .then_some(fields)
    }

    fn string(&self, key: &str) -> Option<String> {
        match self.0.get(key) {
            None => Some(String::new()),
            Some(raw) => Some(
                serde_json::from_str::<Option<String>>(raw.get())
                    .ok()?
                    .unwrap_or_default(),
            ),
        }
    }
}

pub(super) fn parse(text: &str, limit: usize) -> Option<Vec<Package>> {
    let lock = Object::parse(text, &["version", "originHash", "pins", "object"])?;
    let version: u8 = serde_json::from_str(lock.0.get("version")?.get()).ok()?;
    let (pins, url) = match version {
        1 => {
            let object = Object::parse(lock.0.get("object")?.get(), &["pins"])?;
            (*object.0.get("pins")?, "repositoryURL")
        }
        2 | 3 => (*lock.0.get("pins")?, "location"),
        _ => return None,
    };
    let pins: Vec<&RawValue> = serde_json::from_str(pins.get()).ok()?;
    if pins.len() > limit {
        return None;
    }
    let lines: Vec<_> = text.match_indices('\n').map(|(i, _)| i).collect();
    let line = |offset| lines.partition_point(|&i| i < offset) + 1;
    let mut packages = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in pins {
        let pin = Object::parse(
            raw.get(),
            &[
                "identity",
                "kind",
                "location",
                "package",
                "repositoryURL",
                "state",
            ],
        )?;
        let state = Object::parse(
            pin.0.get("state")?.get(),
            &["branch", "revision", "version"],
        )?;
        let location = pin.string(url)?;
        let name = location.strip_prefix("https://")?.trim_end_matches('/');
        let name = name.strip_suffix(".git").unwrap_or(name);
        if !name.contains('/')
            || !name.split('/').all(native::plain)
            || !seen.insert(name.to_owned())
        {
            return None;
        }
        let mut version = state.string("version")?;
        if version.is_empty() {
            // Trivy records the branch instead, and leaves out a pin with neither.
            version = state.string("branch")?;
            if version.is_empty() {
                continue;
            }
            native::plain(&version).then_some(())?;
        }
        let mut pkg = native::package("swift", name, &version, None, vec![])?;
        let span = text.substr_range(raw.get())?;
        pkg.metadata.insert(
            "Locations".into(),
            json!([{"StartLine":line(span.start),"EndLine":line(span.end)}]),
        );
        packages.push(pkg);
    }
    Some(packages)
}

#[test]
fn package_resolved_keeps_repository_names_and_locations() {
    let v3 = r#"{
  "originHash" : "a",
  "pins" : [
    {
      "identity" : "swift-nio",
      "kind" : "remoteSourceControl",
      "location" : "https://github.com/apple/swift-nio.git",
      "state" : { "revision" : "b", "version" : "2.86.0" }
    },
    {
      "identity" : "local",
      "location" : "https://github.com/example/unversioned",
      "state" : { "revision" : "c" }
    }
  ],
  "version" : 3
}"#;
    let packages = parse(v3, 2).unwrap();
    assert_eq!(packages.len(), 1);
    let data = &packages[0].metadata;
    assert_eq!(data["Name"], "github.com/apple/swift-nio");
    assert_eq!(
        data["Identifier"]["PURL"],
        "pkg:swift/github.com/apple/swift-nio@2.86.0"
    );
    assert_eq!(data["Locations"], json!([{"StartLine":4,"EndLine":9}]));
    let branch = v3.replace("\"version\" : \"2.86.0\"", "\"branch\" : \"main\"");
    assert_eq!(parse(&branch, 2).unwrap()[0].metadata["Version"], "main");
    let v1 = r#"{"object":{"pins":[{"package":"A","repositoryURL":"https://example.com/a/A/",
        "state":{"branch":null,"revision":"b","version":"1.0"}}]},"version":1}"#;
    assert_eq!(parse(v1, 1).unwrap()[0].metadata["Name"], "example.com/a/A");
    for invalid in [
        v3.replace("\"version\" : \"2.86.0\"", "\"branch\" : \"a/b\""),
        v3.replace("https://github.com/apple", "git@github.com:apple"),
        v3.replace("example/unversioned", "apple/swift-nio"),
        v3.replace("\"originHash\"", "\"Version\""),
        v3.replace(": 3", ": 4"),
    ] {
        assert!(parse(&invalid, 2).is_none());
    }
}
