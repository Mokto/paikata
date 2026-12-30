//! Pull a single image into a private OCI layout. Never resolve a mutable tag twice.
use super::archive::{self, oci};
use crate::{Context, Hashed, Reason};
use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Read},
    path::Path,
    sync::LazyLock,
    time::Instant,
};
use ureq::{
    Agent, Body,
    http::{HeaderValue, Response, Uri},
};

const HUB: &str = "index.docker.io";
const DOCKER: &str = "application/vnd.docker.distribution.manifest.v2+json";
const LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";

struct Reference<'a> {
    registry: &'a str,
    repository: String,
    version: &'a str,
}

impl<'a> Reference<'a> {
    fn parse(input: &'a str) -> Option<Self> {
        static PATH: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*$").unwrap());
        static HOST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?$").unwrap());
        static TAG: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$").unwrap());
        let (registry, rest) = match input.split_once('/') {
            Some((host, rest)) if host == "localhost" || host.contains(['.', ':']) => (host, rest),
            _ => (HUB, input),
        };
        let registry = if registry == "docker.io" {
            HUB
        } else {
            registry
        };
        let (path, digest) = rest
            .split_once('@')
            .map_or((rest, None), |(p, d)| (p, Some(d)));
        let (name, tag) = path.rsplit_once(':').unwrap_or((path, "latest"));
        if !HOST.is_match(registry)
            || !PATH.is_match(name)
            || name.len() > 255
            || !TAG.is_match(tag)
            || digest.is_some_and(|d| oci::hex(d).is_none())
        {
            return None;
        }
        let repository = if registry == HUB && !name.contains('/') {
            format!("library/{name}")
        } else {
            name.into()
        };
        Some(Self {
            registry,
            repository,
            version: digest.unwrap_or(tag),
        })
    }

    fn host(&self) -> &str {
        if self.registry == HUB {
            "registry-1.docker.io"
        } else {
            self.registry
        }
    }
}

fn configured(reference: &Reference) -> bool {
    let remote = env::var_os("TRIVY_IMAGE_SRC");
    if remote.as_ref().is_some_and(|s| s != "remote")
        || env::vars_os().any(|(key, _)| {
            let k = key.to_string_lossy();
            k.starts_with("TRIVY_")
                && !matches!(
                    &*k,
                    "TRIVY_CACHE_DIR"
                        | "TRIVY_IMAGE_SRC"
                        | "TRIVY_USERNAME"
                        | "TRIVY_PASSWORD"
                        | "TRIVY_REGISTRY_TOKEN"
                )
        })
    {
        return false;
    }
    let present = |name| env::var_os(name).is_some();
    if present("TRIVY_USERNAME") != present("TRIVY_PASSWORD")
        || ["TRIVY_USERNAME", "TRIVY_PASSWORD"].iter().any(|k| {
            env::var_os(k).is_some_and(|s| {
                s.to_str()
                    .is_none_or(|v| v.is_empty() || v.trim() != v || v.contains([',', '"']))
            })
        })
    {
        return false;
    }
    let exists = |path: &Path| path.try_exists().unwrap_or(true);
    if [
        "DOCKER_CONFIG",
        "REGISTRY_AUTH_FILE",
        "XDG_CONFIG_HOME",
        "SSL_CERT_DIR",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .into_iter()
    .any(present)
        || env::var_os("HOME").is_some_and(|h| {
            [".docker/config.json", ".config/containers/auth.json"]
                .iter()
                .any(|p| exists(&Path::new(&h).join(p)))
        })
        || env::var_os("XDG_RUNTIME_DIR")
            .is_some_and(|p| exists(&Path::new(&p).join("containers/auth.json")))
        || reference.registry == "ghcr.io" && present("GITHUB_TOKEN")
        || matches!(
            reference.registry,
            "quay.io" | "registry.k8s.io" | "registry.gitlab.com"
        )
        || [
            "gcr.io",
            "pkg.dev",
            "amazonaws.com",
            "amazonaws.com.cn",
            "aws",
            "azurecr.io",
        ]
        .iter()
        .any(|suffix| reference.registry.ends_with(suffix))
    {
        return false;
    }
    // The default source order is Docker, containerd, Podman, then the registry.
    if remote.is_none()
        && (["DOCKER_HOST", "DOCKER_CONTEXT", "CONTAINERD_ADDRESS"]
            .into_iter()
            .any(present)
            || ["/var/run/docker.sock", "/run/containerd/containerd.sock"]
                .iter()
                .any(|p| exists(Path::new(p)))
            || exists(
                &Path::new(&env::var_os("XDG_RUNTIME_DIR").unwrap_or_default())
                    .join("podman/podman.sock"),
            ))
    {
        return false;
    }
    true
}

fn authorization(scheme: &str, value: &str) -> Result<HeaderValue> {
    ensure!(
        !value.is_empty() && value.len() <= 16 << 10 && value.bytes().all(|b| b.is_ascii_graphic()),
        Reason::ExtractionFailed
    );
    let mut header = HeaderValue::from_str(&format!("{scheme} {value}"))?;
    header.set_sensitive(true);
    Ok(header)
}

fn redirect(host: &str, location: &str) -> Result<String> {
    let destination = if location.starts_with('/') && !location.starts_with("//") {
        format!("https://{host}{location}")
    } else {
        location.to_owned()
    };
    let uri: Uri = destination.parse()?;
    let target = uri.authority().ok_or(Reason::ExtractionFailed)?.as_str();
    let cdn = match host {
        "ghcr.io" => target == "pkg-containers.githubusercontent.com",
        "registry-1.docker.io" => matches!(
            target,
            "production.cloudflare.docker.com"
                | "production.cloudfront.docker.com"
                | "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com"
        ),
        _ => false,
    };
    ensure!(
        uri.scheme_str() == Some("https") && (target == host || cdn),
        Reason::ExtractionFailed
    );
    Ok(destination)
}

struct Client<'a> {
    agent: Agent,
    reference: Reference<'a>,
    auth: Option<HeaderValue>,
    deadline: Instant,
}

impl Client<'_> {
    fn request(
        &self,
        url: &str,
        auth: Option<&HeaderValue>,
        accept: &str,
    ) -> Result<Response<Body>> {
        let mut req = self.agent.get(url).header("Accept", accept);
        if let Some(header) = auth {
            req = req.header("Authorization", header.clone());
        }
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or(Reason::Timeout)?;
        req.config()
            .timeout_global(Some(remaining))
            .build()
            .call()
            .map_err(|e| match e {
                ureq::Error::Timeout(_) => Reason::Timeout.into(),
                _ => Reason::ExtractionFailed.into(),
            })
    }

    fn challenge(&self, header: &str) -> Result<HeaderValue> {
        if let Ok(token) = env::var("TRIVY_REGISTRY_TOKEN")
            && !token.is_empty()
        {
            ensure!(
                header
                    .split_ascii_whitespace()
                    .next()
                    .is_some_and(|s| s.eq_ignore_ascii_case("bearer")),
                Reason::ExtractionFailed
            );
            return authorization("Bearer", &token);
        }
        let basic = match (env::var("TRIVY_USERNAME"), env::var("TRIVY_PASSWORD")) {
            (Ok(user), Ok(password)) => Some(authorization(
                "Basic",
                &STANDARD.encode(format!("{user}:{password}")),
            )?),
            _ => None,
        };
        let (scheme, mut params) = header.split_once(' ').ok_or(Reason::ExtractionFailed)?;
        if scheme.eq_ignore_ascii_case("basic") {
            return basic.ok_or(Reason::ExtractionFailed.into());
        }
        ensure!(
            scheme.eq_ignore_ascii_case("bearer"),
            Reason::ExtractionFailed
        );
        let (mut realm, mut service) = (None, None);
        while !params.is_empty() {
            let (key, rest) = params
                .trim_start()
                .split_once("=\"")
                .ok_or(Reason::ExtractionFailed)?;
            let (value, rest) = rest.split_once('"').ok_or(Reason::ExtractionFailed)?;
            match key {
                "realm" if realm.is_none() => realm = Some(value),
                "service" if service.is_none() => service = Some(value),
                "scope" | "error" => (),
                _ => return Err(Reason::ExtractionFailed.into()),
            }
            params = if rest.is_empty() {
                rest
            } else {
                rest.strip_prefix(',').ok_or(Reason::ExtractionFailed)?
            };
        }
        let realm = realm.ok_or(Reason::ExtractionFailed)?;
        let host = self.reference.host();
        let issuer = if host == "registry-1.docker.io" {
            "auth.docker.io"
        } else {
            host
        };
        let path = realm
            .strip_prefix(&format!("https://{issuer}/"))
            .ok_or(Reason::ExtractionFailed)?;
        ensure!(
            !path.is_empty()
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b)),
            Reason::ExtractionFailed
        );
        let mut url = format!(
            "{realm}?scope=repository:{}:pull",
            self.reference.repository
        );
        if let Some(service) = service {
            ensure!(
                service
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b)),
                Reason::ExtractionFailed
            );
            url.push_str("&service=");
            url.push_str(service);
        }
        let response = self.request(&url, basic.as_ref(), "application/json")?;
        ensure!(response.status() == 200, Reason::ExtractionFailed);
        #[derive(Deserialize)]
        struct Token {
            token: Option<String>,
            access_token: Option<String>,
        }
        let token: Token = serde_json::from_slice(
            &response
                .into_body()
                .into_with_config()
                .limit(64 << 10)
                .read_to_vec()?,
        )?;
        authorization(
            "Bearer",
            &token
                .access_token
                .or(token.token)
                .ok_or(Reason::ExtractionFailed)?,
        )
    }

    fn get(&mut self, kind: &str, id: &str) -> Result<Response<Body>> {
        let host = self.reference.host();
        let url = format!(
            "https://{host}/v2/{}/{kind}/{id}",
            self.reference.repository
        );
        let accept = if kind == "manifests" { ACCEPT } else { "*/*" };
        let mut response = self.request(&url, self.auth.as_ref(), accept)?;
        if response.status() == 401 && self.auth.is_none() {
            let header = response
                .headers()
                .get("www-authenticate")
                .ok_or(Reason::ExtractionFailed)?
                .to_str()?;
            self.auth = Some(self.challenge(header)?);
            response = self.request(&url, self.auth.as_ref(), accept)?;
        }
        if kind == "blobs" && matches!(response.status().as_u16(), 302 | 303 | 307 | 308) {
            let location = response
                .headers()
                .get("location")
                .ok_or(Reason::ExtractionFailed)?
                .to_str()?;
            response = self.request(&redirect(host, location)?, None, accept)?;
        }
        ensure!(response.status() == 200, Reason::ExtractionFailed);
        Ok(response)
    }

    fn blob(&mut self, desc: &oci::Descriptor, root: &Path) -> Result<()> {
        let path = root.join(desc.path().ok_or(Reason::ExtractionFailed)?);
        let mut file = fs::File::create_new(path)?;
        let response = self.get("blobs", &desc.digest)?;
        for digest in response.headers().get_all("docker-content-digest") {
            ensure!(digest == desc.digest.as_str(), Reason::ExtractionFailed);
        }
        let mut reader = Hashed(
            response.into_body().into_reader().take(desc.size + 1),
            Sha256::new(),
        );
        ensure!(
            io::copy(&mut reader, &mut file)? == desc.size
                && format!("sha256:{:x}", reader.1.finalize()) == desc.digest,
            Reason::ExtractionFailed
        );
        Ok(())
    }

    fn resolve(&mut self, root: &Path) -> Result<(oci::Manifest, String)> {
        let mut selected: Option<oci::Descriptor> = None;
        let mut digest = String::new();
        for depth in 0..=4 {
            let id = selected
                .as_ref()
                .map_or(self.reference.version, |d| d.digest.as_str());
            let response = self.get("manifests", id)?;
            let content_type = response
                .body()
                .mime_type()
                .ok_or(Reason::ExtractionFailed)?
                .to_owned();
            let (parts, body) = response.into_parts();
            let bytes = body.into_with_config().limit(1 << 20).read_to_vec()?;
            let hash = archive::sha256(&bytes);
            ensure!(
                !id.starts_with("sha256:") || id == hash,
                Reason::ExtractionFailed
            );
            for header in parts.headers.get_all("docker-content-digest") {
                ensure!(header == hash.as_str(), Reason::ExtractionFailed);
            }
            if let Some(desc) = &selected {
                ensure!(
                    desc.size == bytes.len() as u64 && desc.media_type == content_type,
                    Reason::ExtractionFailed
                );
            } else {
                digest = hash.clone();
            }
            match content_type.as_str() {
                oci::INDEX | LIST if depth < 4 => {
                    let index: oci::Index = serde_json::from_slice(&bytes)?;
                    ensure!(
                        index.schema_version == 2
                            && index.media_type.is_none_or(|t| t == content_type),
                        Reason::ExtractionFailed
                    );
                    let desc = index
                        .manifests
                        .into_iter()
                        .find(|d| {
                            d.platform
                                .as_ref()
                                .is_none_or(|p| p["os"] == "linux" && p["architecture"] == "amd64")
                        })
                        .ok_or(Reason::ExtractionFailed)?;
                    ensure!(
                        oci::hex(&desc.digest).is_some() && desc.size <= 1 << 20,
                        Reason::ExtractionFailed
                    );
                    selected = Some(desc);
                }
                oci::MANIFEST | DOCKER => {
                    let manifest: oci::Manifest = serde_json::from_slice(&bytes)?;
                    ensure!(
                        manifest.schema_version == 2
                            && manifest
                                .media_type
                                .as_ref()
                                .is_none_or(|t| t == &content_type)
                            && matches!(
                                manifest.config.media_type.as_str(),
                                "application/vnd.oci.image.config.v1+json"
                                    | "application/vnd.docker.container.image.v1+json"
                            )
                            && manifest.config.size <= 8 << 20
                            && (1..=256).contains(&manifest.layers.len()),
                        Reason::ExtractionFailed
                    );
                    fs::write(
                        root.join("oci-layout"),
                        br#"{"imageLayoutVersion":"1.0.0"}"#,
                    )?;
                    let descriptor =
                        json!({"mediaType": content_type, "digest": hash, "size": bytes.len()});
                    let index = json!({"schemaVersion": 2, "manifests": [descriptor]});
                    fs::write(root.join("index.json"), index.to_string())?;
                    fs::write(root.join("blobs/sha256").join(&hash[7..]), bytes)?;
                    return Ok((manifest, digest));
                }
                _ => break,
            }
        }
        Err(Reason::UnsupportedInput.into())
    }
}

pub(super) fn pull(ctx: &Context, deadline: Instant) -> Result<Option<Value>> {
    let Some(reference) = Reference::parse(&ctx.input).filter(configured) else {
        return Ok(None);
    };
    let bundle = env::var_os("SSL_CERT_FILE").filter(|p| !p.is_empty());
    let agent = Agent::config_builder()
        .tls_config(crate::tool::tls_config(bundle.as_deref().map(Path::new))?)
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .new_agent();
    let mut client = Client {
        reference,
        auth: None,
        agent,
        deadline,
    };
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join("blobs/sha256"))?;
    let (manifest, digest) = client.resolve(root)?;
    client.blob(&manifest.config, root)?;
    let config: Value = serde_json::from_slice(&crate::evidence(
        &root.join(manifest.config.path().ok_or(Reason::ExtractionFailed)?),
        8 << 20,
    )?)?;
    let arch = config["architecture"]
        .as_str()
        .ok_or(Reason::ExtractionFailed)?
        .to_owned();
    ensure!(
        config["os"].is_string()
            && arch.len() <= 128
            && (config["config"].is_null() || config["config"].is_object()),
        Reason::ExtractionFailed
    );
    let mut image = manifest.image(root, config)?;
    let mut downloaded = std::collections::HashMap::new();
    for layer in &manifest.layers {
        if let Some(size) = downloaded.insert(&layer.digest, layer.size) {
            ensure!(size == layer.size, Reason::ExtractionFailed);
        } else {
            client.blob(layer, root)?;
        }
    }
    let inventory = image
        .as_mut()
        .ok_or("archive")
        .and_then(|image| super::inventory(ctx, image, None, deadline));
    let mut bom = match inventory {
        Ok(native) => native.bom,
        Err(reason) => {
            ctx.cli.fallback("image", reason);
            let seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
            ensure!(seconds > 0, Reason::Timeout);
            crate::sbom::from_layout(ctx, root, seconds)?
        }
    };
    let r = client.reference;
    let repo = if r.registry == HUB {
        r.repository
            .strip_prefix("library/")
            .unwrap_or(&r.repository)
            .to_owned()
    } else {
        format!("{}/{}", r.registry, r.repository)
    };
    let tag = (!r.version.starts_with("sha256:")).then(|| format!("{repo}:{}", r.version));
    let url = format!("{}/{}", r.registry, r.repository);
    super::encode::remote(
        &mut bom,
        &url,
        &format!("{repo}@{digest}"),
        tag.as_deref(),
        &arch,
    )?;
    Ok(Some(bom))
}

#[test]
fn scoped_reference_and_blob_destinations() {
    for name in [
        "alpine",
        "docker.io/alpine:latest",
        "index.docker.io/library/alpine",
    ] {
        let r = Reference::parse(name).unwrap();
        assert_eq!(
            (r.host(), r.repository.as_str(), r.version),
            ("registry-1.docker.io", "library/alpine", "latest")
        );
    }
    let digest = format!("sha256:{}", "a".repeat(64));
    let name = format!("localhost:5000/org/demo:stable@{digest}");
    let r = Reference::parse(&name).unwrap();
    assert_eq!(
        (r.host(), r.repository.as_str(), r.version),
        ("localhost:5000", "org/demo", digest.as_str())
    );
    for name in [
        "https://example.org/a",
        "a/../b",
        "foo:bar/baz",
        "a/b@bad",
        "a//b",
        "app:../foo",
    ] {
        assert!(Reference::parse(name).is_none(), "{name}");
    }
    let cdn = "https://pkg-containers.githubusercontent.com/blob?sig=fixture";
    assert!(redirect("ghcr.io", cdn).is_ok());
    assert!(redirect("example.org", cdn).is_err());
    for location in [
        "http://ghcr.io/a",
        "//ghcr.io/a",
        "https://ghcr.io@other.example/a",
        "https://ghcr.io:8443/a",
        "https://ghcr.io.other.example/",
    ] {
        assert!(redirect("ghcr.io", location).is_err());
    }
}
