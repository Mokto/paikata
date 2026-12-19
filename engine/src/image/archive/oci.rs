use super::{Blob, Encoding, Hashed, Outer, Timed, sha256};
use serde::{Deserialize, de::IgnoredAny};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    time::Instant,
};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Descriptor {
    media_type: String,
    size: u64,
    digest: String,
    #[serde(rename = "annotations")]
    _annotations: Option<IgnoredAny>,
    #[serde(rename = "platform")]
    _platform: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Index {
    schema_version: u32,
    media_type: Option<String>,
    manifests: [Descriptor; 1],
    #[serde(rename = "annotations")]
    _annotations: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    media_type: Option<String>,
    config: Descriptor,
    layers: Vec<Descriptor>,
    #[serde(rename = "annotations")]
    _annotations: Option<IgnoredAny>,
}

fn hex(digest: &str) -> Option<&str> {
    let h = digest.strip_prefix("sha256:")?;
    (h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')))
    .then_some(h)
}

pub(super) fn matches(name: &str, digest: &str) -> bool {
    name.strip_prefix("blobs/sha256/")
        .is_some_and(|h| Some(h) == digest.strip_prefix("sha256:"))
}

impl Descriptor {
    fn name(&self, outer: &Outer) -> Option<String> {
        let name = format!("blobs/sha256/{}", hex(&self.digest)?);
        (outer.entries.get(&name)?.1 == self.size).then_some(name)
    }

    fn read(&self, outer: &mut Outer, limit: u64) -> Option<(String, Vec<u8>)> {
        let name = self.name(outer)?;
        let bytes = outer.read(&name, limit)?;
        (sha256(&bytes) == self.digest).then_some((name, bytes))
    }
}

pub(super) struct Layout {
    pub id: String,
    pub config: serde_json::Value,
    pub layers: Vec<Blob>,
    metadata: Vec<(String, Vec<u8>)>,
}

pub(super) fn parse(outer: &mut Outer) -> Option<Layout> {
    let version = outer.read("oci-layout", 4096)?;
    if serde_json::from_slice::<serde_json::Value>(&version).ok()?["imageLayoutVersion"] != "1.0.0"
    {
        return None;
    }
    let mut metadata = vec![
        ("oci-layout".into(), version),
        ("index.json".into(), outer.read("index.json", 1 << 20)?),
    ];
    loop {
        let index: Index = serde_json::from_slice(&metadata.last()?.1).ok()?;
        if index.schema_version != 2 || index.media_type.is_some_and(|t| t != INDEX) {
            return None;
        }
        let [desc] = index.manifests;
        metadata.push(desc.read(outer, 1 << 20)?);
        match desc.media_type.as_str() {
            MANIFEST => break,
            INDEX if metadata.len() < 6 => continue,
            _ => return None,
        }
    }
    let manifest: Manifest = serde_json::from_slice(&metadata.last()?.1).ok()?;
    if manifest.schema_version != 2
        || manifest.media_type.is_some_and(|t| t != MANIFEST)
        || manifest.config.media_type != "application/vnd.oci.image.config.v1+json"
        || !(1..=256).contains(&manifest.layers.len())
    {
        return None;
    }
    let file = manifest.config.read(outer, 8 << 20)?;
    let config: serde_json::Value = serde_json::from_slice(&file.1).ok()?;
    metadata.push(file);
    let root = &config["rootfs"];
    let ids = root["diff_ids"].as_array()?;
    if root["type"] != "layers" || ids.len() != manifest.layers.len() {
        return None;
    }
    let mut layers = Vec::new();
    let mut remaining = 2u64 << 30;
    for (layer, id) in manifest.layers.into_iter().zip(ids) {
        remaining = remaining.checked_sub(layer.size)?;
        let diff = id.as_str()?;
        hex(diff)?;
        let encoding = match layer.media_type.as_str() {
            "application/vnd.oci.image.layer.v1.tar" if layer.digest == diff => Encoding::Tar,
            "application/vnd.oci.image.layer.v1.tar+gzip" => Encoding::Gzip,
            "application/vnd.oci.image.layer.v1.tar+zstd" => Encoding::Zstd,
            _ => return None,
        };
        layers.push(Blob {
            name: layer.name(outer)?,
            encoding: Some(encoding),
        });
    }
    Some(Layout {
        id: manifest.config.digest,
        config,
        layers,
        metadata,
    })
}

// Trivy opens OCI directories, not OCI-only tars. Only fixed names and verified SHA-256
// blob names may cross into the scratch directory; never unpack a layer or a tar path.
pub(crate) fn layout(path: &Path, deadline: Instant) -> Option<tempfile::TempDir> {
    let mut outer = Outer::open(path)?;
    if outer.entries.contains_key("manifest.json") {
        return None;
    }
    let layout = parse(&mut outer)?;
    let dir = tempfile::tempdir().ok()?;
    let blobs = dir.path().join("blobs/sha256");
    fs::create_dir_all(&blobs).ok()?;
    for (name, bytes) in layout.metadata {
        fs::write(dir.path().join(name), bytes).ok()?;
    }
    for layer in layout.layers {
        let &(at, size) = outer.entries.get(&layer.name)?;
        outer.file.seek(SeekFrom::Start(at)).ok()?;
        let mut input = Hashed(Timed((&mut outer.file).take(size), deadline), Sha256::new());
        let mut magic = [0; 4];
        input.read_exact(&mut magic).ok()?;
        if Some(Encoding::detect(magic)) != layer.encoding {
            return None;
        }
        let mut dest = fs::File::create_new(dir.path().join(&layer.name)).ok()?;
        dest.write_all(&magic).ok()?;
        if io::copy(&mut input, &mut dest).ok()? + 4 != size
            || !matches(&layer.name, &format!("sha256:{:x}", input.1.finalize()))
        {
            return None;
        }
    }
    Some(dir)
}
