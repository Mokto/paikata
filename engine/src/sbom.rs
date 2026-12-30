use crate::{
    Analysis, Context, Finding, Mode, Report, check, dependency, deps, eol, report::write_json,
    scanners::osv, tool,
};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    fs,
    path::Path,
};

#[derive(Default)]
pub struct Generated {
    bom: Option<Value>,
    image_rows: Option<Value>,
}

#[derive(Default)]
struct Inventory {
    source: Cell<Option<deps::Source>>,
    issues: RefCell<Vec<crate::scanners::trivy::ConfigurationIssue>>,
    generated: RefCell<Generated>,
}

pub fn create(ctx: &Context, report: &mut Report, source: Option<deps::Source>) -> Generated {
    let inventory = Inventory {
        source: Cell::new(source),
        ..Default::default()
    };
    check(&inventory, ctx, report);
    inventory.generated.into_inner()
}

enum Recheck {
    Source(Option<crate::image::SavedLicenses>),
    Image(Option<crate::image::SavedLicenses>),
}
impl Recheck {
    fn from_bom(bom: &Value) -> Self {
        if bom["metadata"]["component"]["type"] == "container" {
            Self::Image(None)
        } else {
            Self::Source(None)
        }
    }
}

pub fn existing(ctx: &Context) -> bool {
    matches!(ctx.cli.command, Mode::Sbom { .. }) && Path::new(&ctx.input).is_file()
}

fn path(ctx: &Context) -> std::path::PathBuf {
    if existing(ctx) || matches!(ctx.cli.command, Mode::Deployed { .. }) {
        Path::new(&ctx.input).to_owned()
    } else {
        ctx.cli.out.join("sbom.cdx.json")
    }
}

pub fn read_metadata(path: &Path) -> Result<Value> {
    Ok(parse_saved(&fs::read(path)?, Read::Metadata)?["metadata"].take())
}

fn parse(bytes: &[u8]) -> Result<Value> {
    let v: Value = serde_json::from_slice(bytes)?;
    validate(&v)?;
    Ok(v)
}

enum Read<'a> {
    Metadata,
    Recheck,
    Compact(&'a mut Vec<dependency::Link>),
}

fn parse_saved(bytes: &[u8], mode: Read<'_>) -> Result<Value> {
    use serde::{Deserialize, Deserializer, de};

    // IgnoredAny would accept invalid strings that the full document reader rejects.
    struct Validated;
    impl<'de> Deserialize<'de> for Validated {
        fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            Value::deserialize(input)?;
            Ok(Self)
        }
    }

    struct Component<const COMPACT: bool>(Value);
    impl<'de, const COMPACT: bool> Deserialize<'de> for Component<COMPACT> {
        fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            let mut value = Value::deserialize(input)?;
            let Some(fields) = value.as_object_mut() else {
                return Ok(Self(value));
            };
            // Rechecks pass the original file to external readers, not this in-memory view.
            if COMPACT && fields.get("type").is_some_and(|kind| kind == "library") {
                fields.retain(|key, _| {
                    matches!(
                        key.as_str(),
                        "type" | "bom-ref" | "name" | "group" | "version" | "purl" | "properties"
                    )
                });
                if let Some(props) = fields.get_mut("properties").and_then(Value::as_array_mut) {
                    props.retain(|p| {
                        p["name"].as_str().is_some_and(|name| {
                            name == "aquasecurity:trivy:PkgID" || name.starts_with("paikata:")
                        })
                    });
                    props.shrink_to_fit();
                }
            } else {
                if fields.get("description").is_some_and(Value::is_string) {
                    fields.shift_remove("description");
                }
                if fields
                    .get("externalReferences")
                    .is_some_and(Value::is_array)
                {
                    fields.shift_remove("externalReferences");
                }
            }
            Ok(Self(value))
        }
    }

    struct RecheckVisitor<'a>(Read<'a>);
    impl<'de> de::Visitor<'de> for RecheckVisitor<'_> {
        type Value = Value;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a CycloneDX inventory")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let mut bom = serde_json::Map::new();
            let mut links = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                if bom.is_empty() && key.starts_with("$serde_json::") {
                    return Err(de::Error::custom("reserved JSON key"));
                }
                let value = match (key.as_str(), &self.0) {
                    ("components" | "dependencies", Read::Metadata) => {
                        map.next_value::<Vec<Validated>>()?;
                        Value::Array(Vec::new())
                    }
                    ("dependencies", Read::Compact(_)) => {
                        links = map.next_value()?;
                        continue;
                    }
                    ("components", Read::Compact(_)) => {
                        let rows: Vec<Component<true>> = map.next_value()?;
                        Value::Array(rows.into_iter().map(|row| row.0).collect())
                    }
                    ("components", Read::Recheck) => {
                        let rows: Vec<Component<false>> = map.next_value()?;
                        Value::Array(rows.into_iter().map(|row| row.0).collect())
                    }
                    _ => map.next_value()?,
                };
                bom.insert(key, value);
            }
            if let Read::Compact(out) = self.0 {
                *out = links;
            }
            Ok(Value::Object(bom))
        }
    }

    let mut input = serde_json::Deserializer::from_slice(bytes);
    let bom = match input.deserialize_map(RecheckVisitor(mode)) {
        Ok(bom) => bom,
        // Preserve serde_json's reserved keys and last-wins duplicate fields.
        Err(error) if error.is_data() => return parse(bytes),
        Err(error) => return Err(error.into()),
    };
    input.end()?;
    validate(&bom)?;
    Ok(bom)
}

fn read_saved(
    ctx: &Context,
    links: &mut Vec<dependency::Link>,
    image_rows: &mut Option<Value>,
) -> Result<(Value, Recheck, Result<deps::Saved, &'static str>)> {
    let path = path(ctx);
    let deployed = matches!(ctx.cli.command, Mode::Deployed { .. });
    let cached = ctx.cli.cached_databases()
        && !crate::upgrade::advisories::custom_settings()
        && path.metadata()?.len() <= 16 << 20;
    let mapped = ctx.cli.staged.as_ref().and_then(|staged| {
        // SAFETY: only the verified private copy is mapped. No writer or subprocess runs
        // until read_saved returns and the mapping has been dropped.
        unsafe {
            memmap2::MmapOptions::new()
                .map_copy_read_only(staged.file.as_file())
                .ok()
                .map(|bytes| (bytes, staged.json_len))
        }
    });
    // Native source and licence eligibility compare the full graph with the original bytes.
    let mode = if cached {
        Read::Recheck
    } else {
        Read::Compact(links)
    };
    let (bom, bytes) = if let Some((bytes, len)) = &mapped {
        (
            parse_saved(&bytes[..*len], mode)?,
            cached.then_some(Cow::Borrowed(&bytes[..])),
        )
    } else if cached {
        let bytes = crate::evidence(&path, 16 << 20)?;
        (parse_saved(&bytes, mode)?, Some(Cow::Owned(bytes)))
    } else if let Some(staged) = &ctx.cli.staged {
        use std::io::{BufReader, Seek};
        let mut file = staged.file.as_file();
        file.rewind()?;
        let bom = serde_json::from_reader(BufReader::new(file))?;
        validate(&bom)?;
        (bom, None)
    } else {
        (parse_saved(&fs::read(&path)?, mode)?, None)
    };
    if deployed || matches!(Recheck::from_bom(&bom), Recheck::Image(_)) {
        let licenses = bytes.and_then(|b| crate::image::check_saved(ctx, &bom, &b, image_rows));
        Ok((bom, Recheck::Image(licenses), Err("inventory")))
    } else {
        let native = bytes
            .ok_or("inventory")
            .and_then(|b| ctx.cli.timed("deps", || deps::Saved::decode(&bom, &b)));
        let licenses = native
            .as_ref()
            .is_ok_and(deps::Saved::bundler_without_license_evidence)
            .then(crate::image::SavedLicenses::default);
        Ok((bom, Recheck::Source(licenses), native))
    }
}

fn validate(v: &Value) -> Result<()> {
    ensure!(
        v["bomFormat"] == "CycloneDX" && v["specVersion"].is_string() && v["components"].is_array(),
        "invalid inventory"
    );
    Ok(())
}

pub fn analyze(
    ctx: &Context,
    report: &mut Report,
    start: usize,
    generated: Generated,
) -> Result<()> {
    let bom = packages(ctx, report, start, None, None, generated)?;
    lifecycle(ctx, report, bom);
    Ok(())
}

pub fn packages(
    ctx: &Context,
    report: &mut Report,
    start: usize,
    source: Option<osv::Scan>,
    mut snapshot: Option<crate::upgrade::advisories::Snapshot>,
    mut generated: Generated,
) -> Result<Option<Value>> {
    let saved = existing(ctx);
    let mut links = Vec::new();
    let (mut inventory, recheck, native) =
        if saved || matches!(ctx.cli.command, Mode::Deployed { .. }) {
            match read_saved(ctx, &mut links, &mut generated.image_rows) {
                Ok((bom, recheck, native)) => (Some(bom), recheck, native),
                Err(_) if saved => anyhow::bail!("invalid CycloneDX input"),
                Err(_) => (None, Recheck::Image(None), Err("inventory")),
            }
        } else {
            (generated.bom, Recheck::Image(None), Err("inventory"))
        };
    let verified = if let Some(scan) = source {
        let scan = ctx.cli.timed("osv_inventory", || {
            osv::lookup(ctx, Some(scan), inventory.as_mut(), &links)
        });
        osv::merge(ctx, report, start, "deps", true, scan)
    } else if saved || matches!(ctx.cli.command, Mode::Image { .. } | Mode::Deployed { .. }) {
        let scan = std::thread::scope(|scope| {
            scope.spawn(|| {
                if let Some(rows) = generated.image_rows
                    && let Ok(findings) = deps::rows(ctx, rows, recheck.prefixes()[0])
                {
                    report.findings.extend(findings);
                    return;
                }
                let reason = match native.map(|input| ctx.cli.timed("deps", || input.check(ctx))) {
                    Ok(Some((findings, rows))) => {
                        report.findings.extend(findings);
                        snapshot = Some(rows);
                        return;
                    }
                    Ok(None) => "advisories",
                    Err(_) if !ctx.cli.cached_databases() => "online",
                    Err(part) => part,
                };
                if saved && matches!(recheck, Recheck::Source(_)) {
                    ctx.cli.fallback("recheck", reason);
                }
                check(&recheck, ctx, report);
            });
            ctx.cli.timed("osv_inventory", || {
                osv::lookup(ctx, None, inventory.as_mut(), &links)
            })
        });
        osv::merge(ctx, report, start, recheck.prefixes()[0], false, scan)
    } else {
        osv::Matches::new()
    };
    if let Err(error) = ctx.cli.timed("remediation", || {
        crate::upgrade::apply(ctx, &mut report.findings[start..], verified, snapshot)
    }) {
        eprintln!("dependency upgrade verification: incomplete");
        report.fail(ctx.scope("remediation"), crate::Reason::classify(&error));
    }
    if let Some(bom) = &inventory {
        ctx.cli.components(bom);
        ctx.cli.timed("dependency_paths", || {
            dependency::apply(bom, &links, &mut report.findings[start..])
        });
    }
    Ok(inventory)
}

pub fn lifecycle(ctx: &Context, report: &mut Report, inventory: Option<Value>) {
    if let Some(bom) = inventory {
        check(&eol::Lifecycle(&bom), ctx, report);
    } else {
        report.fail(ctx.scope("eol"), crate::Reason::ExtractionFailed);
    }
}

fn convert(ctx: &Context, inventory: deps::TrivyReport) -> Result<Value> {
    let input = tempfile::NamedTempFile::new()?;
    inventory.write_conversion_input(&input)?;
    let v = tool::json(
        tool::binary("trivy")
            .args([
                "convert",
                "--quiet",
                "--ignorefile",
                "/dev/null",
                "--format",
                "cyclonedx",
            ])
            .arg(input.path()),
        ctx.cli.timeout,
        &[0],
    )?;
    validate(&v)?;
    Ok(v)
}

fn generate(ctx: &Context) -> Result<Value> {
    let image = matches!(ctx.cli.command, Mode::Image { .. });
    let mut cmd = deps::trivy(ctx, if image { "image" } else { "fs" });
    cmd.args(["--format", "cyclonedx"]);
    if matches!(ctx.cli.command, Mode::Image { archive: true, .. }) {
        if let Some(dir) = crate::image::oci_layout(ctx) {
            return from_layout(ctx, dir.path(), ctx.cli.timeout);
        }
        cmd.arg("--input");
    } else if image && ctx.cli.offline {
        cmd.args(["--image-src", "docker"]);
    }
    let v = tool::advisory_json(cmd.arg(&ctx.input), ctx.cli.timeout)?;
    validate(&v)?;
    Ok(v)
}

pub(crate) fn from_layout(ctx: &Context, dir: &Path, seconds: u64) -> Result<Value> {
    let mut cmd = deps::trivy(ctx, "image");
    if matches!(ctx.cli.command, Mode::Image { archive: false, .. }) {
        cmd.env_remove("TRIVY_REGISTRY_TOKEN")
            .env_remove("TRIVY_USERNAME")
            .env_remove("TRIVY_PASSWORD");
    }
    // Trivy caches by diff ID, so a Docker cache hit can give the wrong OCI blob digest.
    if std::env::var_os("TRIVY_CACHE_BACKEND").is_none() {
        cmd.env("TRIVY_CACHE_BACKEND", "memory");
    }
    let mut v: Value = tool::advisory_json(
        cmd.args(["--format", "cyclonedx", "--input"]).arg(dir),
        seconds,
    )?;
    validate(&v)?;
    ensure!(
        v["metadata"]["component"]["type"] == "container",
        crate::Reason::ExtractionFailed
    );
    v["metadata"]["component"]["name"] = Value::String(ctx.input.clone());
    Ok(v)
}

impl Analysis for Inventory {
    fn name(&self) -> &'static str {
        "CycloneDX inventory"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["sbom"]
    }
    fn issues(&self) -> Vec<crate::scanners::trivy::ConfigurationIssue> {
        self.issues.take()
    }
    fn run(&self, ctx: &Context, _: &mut Vec<Finding>) -> Result<()> {
        let directory = matches!(ctx.cli.command, Mode::Sbom { .. });
        let source = if directory {
            deps::source(ctx, None, deps::prepare(ctx)).ok()
        } else {
            self.source.take()
        };
        let has_source = source.is_some();
        let mut v = if let Some(source) = source {
            let mut bom = match source.cyclonedx() {
                Some(bom) => bom,
                None => convert(ctx, source.inventory).or_else(|_| generate(ctx))?,
            };
            dependency::store(&mut bom, &source.labels);
            bom
        } else if matches!(ctx.cli.command, Mode::Image { archive: true, .. }) {
            let target = fs::canonicalize(&ctx.cli.out)?.join("sbom.cdx.json");
            match crate::image::check(ctx, &target) {
                Ok(native) => {
                    self.generated.borrow_mut().image_rows = native.rows;
                    native.bom
                }
                Err(reason) => {
                    ctx.cli.fallback("image", reason);
                    generate(ctx)?
                }
            }
        } else if matches!(ctx.cli.command, Mode::Image { archive: false, .. })
            && !ctx.cli.offline
            && let Some(bom) = crate::image::remote(ctx)?
        {
            bom
        } else {
            generate(ctx)?
        };
        let mut metadata = Ok(());
        if directory {
            let needs_labels = v["components"]
                .as_array()
                .is_some_and(|items| items.iter().any(|c| c["type"] == "application"));
            let issues = &mut self.issues.borrow_mut();
            metadata = crate::scanners::osv::inventory(ctx, &mut v, issues).and_then(|_| {
                ensure!(has_source || !needs_labels, crate::Reason::ExtractionFailed);
                Ok(())
            });
        }
        validate(&v)?;
        v.sort_all_objects();
        write_json(&ctx.cli.out.join("sbom.cdx.json"), &v)?;
        self.generated.borrow_mut().bom = Some(v);
        metadata
    }
}

impl Analysis for Recheck {
    fn name(&self) -> &'static str {
        "inventory vulnerabilities and licenses"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        match self {
            Self::Image(_) => &["image", "license"],
            Self::Source(_) => &["deps", "license"],
        }
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let path = path(ctx).canonicalize()?;
        findings.extend(deps::recheck(
            ctx,
            path.to_str().context("invalid path")?,
            self.prefixes()[0],
            match self {
                Self::Image(licenses) | Self::Source(licenses) => licenses.as_ref(),
            },
        )?);
        Ok(())
    }
}

#[test]
fn only_published_inventories_reach_package_analysis() -> Result<()> {
    use clap::Parser;
    let input = tempfile::tempdir()?;
    let out = tempfile::tempdir()?;
    let mut cli = crate::Cli::parse_from(["paikata", "sbom", "input", "--offline"]);
    cli.out = out.path().to_owned();
    let ctx = Context {
        cli: &cli,
        input: input.path().to_str().unwrap().to_owned(),
        ..crate::fixture()
    };
    let mut report = Report::new();
    let generated = create(&ctx, &mut report, None);
    let file = path(&ctx);
    let published = parse(&fs::read(&file)?)?;
    fs::remove_file(&file)?;
    assert_eq!(
        packages(&ctx, &mut report, 0, None, None, generated)?,
        Some(published)
    );
    assert!(report.failed_scopes.is_empty());

    fs::create_dir(&file)?;
    let failed = create(&ctx, &mut report, None);
    assert!(report.failed_scopes.contains(&ctx.scope("sbom")));
    assert!(packages(&ctx, &mut report, 0, None, None, failed)?.is_none());
    Ok(())
}

#[test]
fn indexing_validates_graph_rows_without_retaining_them() -> Result<()> {
    let bytes = include_bytes!("../../fixtures/json/image.cdx.json");
    let mut expected = parse(bytes)?;
    for key in ["components", "dependencies"] {
        let rows = expected[key].as_array_mut().unwrap();
        assert!(!rows.is_empty());
        rows.clear();
    }
    assert_eq!(parse_saved(bytes, Read::Metadata)?, expected);
    for key in ["components", "dependencies", "other"] {
        let invalid = format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.7","components":[],"{key}":[{{"value":"\uD800"}}]}}"#
        );
        assert!(parse_saved(invalid.as_bytes(), Read::Metadata).is_err());
    }
    Ok(())
}

#[test]
fn rechecked_components_release_descriptions_and_external_references() -> Result<()> {
    let bytes = br#"{
        "bomFormat":"CycloneDX","specVersion":"1.5","description":"root",
        "externalReferences":[],
        "components":[{"description":"a\"b","name":"first","extra":{"description":"nested","externalReferences":[]},
                       "externalReferences":[{"type":"documentation","url":"https://example.invalid"}]},
                      {"description":"old","description":42,"externalReferences":[],"externalReferences":false},null]
    }"#;
    let mut expected = parse(bytes)?;
    let component = expected["components"][0].as_object_mut().unwrap();
    component.shift_remove("description");
    component.shift_remove("externalReferences");
    let parse_recheck = |bytes: &[u8]| parse_saved(bytes, Read::Recheck);
    assert_eq!(parse_recheck(bytes)?, expected);
    let duplicate =
        br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":null,"components":[]}"#;
    assert_eq!(parse_recheck(duplicate)?, parse(duplicate)?);
    let malformed =
        br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"description":"\uD800"}]}"#;
    assert!(parse_recheck(malformed).is_err());
    let malformed = br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"externalReferences":[{"url":"\uD800"}]}]}"#;
    assert!(parse_recheck(malformed).is_err());
    Ok(())
}

#[test]
fn compact_libraries_preserve_dependency_and_manifest_evidence() -> Result<()> {
    let input = br#"{
        "bomFormat":"CycloneDX","specVersion":"1.5",
        "components":[
            {"type":"application","properties":[{"name":"aquasecurity:trivy:Type","value":"npm"}]},
            {"type":"library","bom-ref":"id","name":"name","group":"g","version":"1","purl":"pkg:cpan/name@1",
             "licenses":[{"expression":"MIT"}],"hashes":[],"supplier":{"name":"vendor"},
             "properties":[{"name":"aquasecurity:trivy:PkgID","value":"one"},
                           {"name":"aquasecurity:trivy:PkgID","value":"two"},
                           {"name":"paikata:cpan:manifest","value":"cpanfile"},
                           {"name":"other","value":"discard"}]},
            {"type":"library","properties":false},null]
    }"#;
    let mut expected = parse(input)?;
    assert_eq!(parse_saved(input, Read::Recheck)?, expected);
    let library = expected["components"][1].as_object_mut().unwrap();
    for key in ["licenses", "hashes", "supplier"] {
        library.shift_remove(key);
    }
    library["properties"].as_array_mut().unwrap().pop();
    assert_eq!(
        parse_saved(input, Read::Compact(&mut Vec::new()))?,
        expected
    );
    let invalid = br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","supplier":{"name":"\uD800"}}]}"#;
    assert!(parse_saved(invalid, Read::Compact(&mut Vec::new())).is_err());
    Ok(())
}

#[test]
fn compact_graph_preserves_order_duplicates_and_full_validation() -> Result<()> {
    let read = |fields: &str| {
        let bytes =
            format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","components":[],{fields}}}"#);
        let mut links = Vec::new();
        let bom = parse_saved(bytes.as_bytes(), Read::Compact(&mut links))?;
        Ok::<_, anyhow::Error>((bom, links))
    };
    let (bom, links) = read(
        r#""dependencies":[{"ref":"old"}],"dependencies":[
        {"ref":"a","dependsOn":["b",false,"a","b"]},{"ref":"a","dependsOn":[]},
        {"ref":"c"}]"#,
    )?;
    assert!(bom.get("dependencies").is_none());
    let edges: Vec<_> = dependency::links(&[], &links)
        .map(|(key, children)| (key, children.unwrap().iter().collect::<Vec<_>>()))
        .collect();
    assert_eq!(
        edges,
        [("a", vec!["b", "a", "b"]), ("a", vec![]), ("c", vec![])]
    );
    let (bom, links) =
        read(r#""dependencies":[{"ref":"old"}],"dependencies":[{"ref":"a","dependsOn":false}]"#)?;
    assert!(links.is_empty());
    assert_eq!(bom["dependencies"][0]["dependsOn"], false);
    assert!(read(r#""dependencies":[{"ref":"a","extra":"\uD800"}]"#).is_err());
    Ok(())
}

#[test]
fn standalone_and_staged_rechecks_preserve_input_and_reject_trailing_data() -> Result<()> {
    use clap::Parser;
    use sha2::{Digest, Sha256};
    let file = tempfile::NamedTempFile::new()?;
    let expected = parse(include_bytes!("../../fixtures/json/image.cdx.json"))?;
    let mut bom = expected.clone();
    bom["components"][0]["description"] = "saved text".into();
    bom["components"][0]["externalReferences"] = serde_json::json!([{"type":"documentation"}]);
    let check = |bytes: &[u8], stage: bool| -> Result<()> {
        fs::write(file.path(), bytes)?;
        let mut cli = crate::Cli::parse_from(["paikata", "sbom", "input", "--offline"]);
        let mut input = file.path().to_str().unwrap().to_owned();
        if stage {
            let digest = format!("{:x}", Sha256::digest(bytes));
            let staged = crate::worker::stage_inventory(file.path(), &digest)?;
            input = staged.file.path().to_str().unwrap().to_owned();
            cli.staged = Some(staged);
        }
        let ctx = Context {
            cli: &cli,
            input,
            ..crate::fixture()
        };
        let mut links = Vec::new();
        let result = read_saved(&ctx, &mut links, &mut None);
        assert_eq!(fs::read(&ctx.input)?, bytes);
        let mut bom = result?.0;
        let mut expected = expected.clone();
        if bytes.len() > 16 << 20 {
            assert!(!links.is_empty());
        }
        if !links.is_empty() {
            assert!(bom.get("dependencies").is_none());
            bom["dependencies"] = serde_json::to_value(links)?;
            expected["components"][1]["properties"] = serde_json::json!([
                {"name":"aquasecurity:trivy:PkgID","value":"python3.7@3.7.3-2"}
            ]);
        }
        assert_eq!(bom, expected);
        Ok(())
    };
    for stage in [false, true] {
        let mut bytes = serde_json::to_vec(&bom)?;
        check(&bytes, stage)?;
        bytes.resize((16 << 20) + 1, b' ');
        check(&bytes, stage)?;
        bytes.extend_from_slice(b"{}");
        assert!(check(&bytes, stage).is_err());
    }
    Ok(())
}

#[test]
fn trivy_rechecks_synthetic_inventory() {
    let v = serde_json::from_str(include_str!("../../fixtures/json/image.cdx.json")).unwrap();
    validate(&v).unwrap();
    assert_eq!(Recheck::from_bom(&v).prefixes(), ["image", "license"]);
    assert_eq!(
        Recheck::from_bom(&serde_json::json!({"metadata":{"component":{"type":"application"}}}))
            .prefixes(),
        ["deps", "license"]
    );
    let r = serde_json::from_str(include_str!("../../fixtures/json/recheck.json")).unwrap();
    let f = deps::parse(&crate::fixture(), r, "image").unwrap();
    assert_eq!(f[0].package.as_deref(), Some("python3.7"));
    assert_eq!(f[0].ids, ["CVE-2019-10160"]);
}
