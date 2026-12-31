use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

const REVISION: &str = "eda971839e4407f83af4280b5ccace8019d25370";

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .unwrap()
}

fn findings(dir: &Path, failed: &[&str]) -> Vec<Value> {
    let report = read(&dir.join("findings.json"));
    let sarif = read(&dir.join("findings.sarif"));
    assert_eq!(report["schema_version"], 1);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(report["failed_scopes"], json!(failed), "{}", dir.display());
    let run = &sarif["runs"][0];
    assert_eq!(run["properties"]["failed_scopes"], report["failed_scopes"]);
    assert_eq!(run["properties"]["diagnostics"], report["diagnostics"]);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(
        failed
            .iter()
            .all(|scope| diagnostics.iter().any(|d| d["scope"] == *scope))
    );
    for d in diagnostics {
        assert!(failed.contains(&d["scope"].as_str().unwrap()));
        assert!(d["code"].is_string() && d["message"].is_string());
    }
    let mut rows = report["findings"].as_array().unwrap().clone();
    let mut results = run["results"].as_array().unwrap().clone();
    rows.sort_by(|a, b| a["fingerprint"].as_str().cmp(&b["fingerprint"].as_str()));
    results.sort_by(|a, b| {
        a["partialFingerprints"]["wipSec/v1"]
            .as_str()
            .cmp(&b["partialFingerprints"]["wipSec/v1"].as_str())
    });
    assert_eq!(rows.len(), results.len());
    assert!(
        rows.windows(2)
            .all(|pair| pair[0]["fingerprint"] != pair[1]["fingerprint"]),
        "duplicate fixture identity"
    );
    for (row, result) in rows.iter().zip(results) {
        assert_eq!(row["fingerprint"].as_str().unwrap().len(), 64);
        assert_eq!(
            result["partialFingerprints"]["wipSec/v1"],
            row["fingerprint"]
        );
        assert_eq!(result["properties"]["scope"], row["scope"]);
        assert_eq!(row["issue_id"].as_str().unwrap().len(), 64);
        for key in ["issue_id", "sources", "ids"] {
            assert_eq!(result["properties"][key], row[key]);
        }
        assert_eq!(result["properties"]["severity"], row["severity"]);
        assert!(row["remediation"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(result["properties"]["remediation"], row["remediation"]);
        assert_eq!(result["properties"]["dependency"], row["dependency"]);
        assert_eq!(result["properties"]["upgrade"], row["upgrade"]);
        assert_eq!(
            result["ruleId"],
            format!(
                "{}/{}",
                row["tool"].as_str().unwrap(),
                row["rule_id"].as_str().unwrap()
            )
        );
    }
    rows
}

fn replay(root: &Path, name: &str, args: &[&str], failed: &[&str]) -> Vec<Value> {
    let out = root.join(name);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_paikata"));
    cmd.env_clear()
        .env("PAIKATA_WORKER_CPUS", "2")
        .env("GIT_BIN", root.join("git"))
        .env("CURL_BIN", root.join("curl"))
        .env("PATH", root)
        .env(
            "HTTPS_PROXY",
            fs::read_to_string(root.join("proxy")).unwrap(),
        )
        .env("SSL_CERT_FILE", root.join("cert.pem"))
        .env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", root.join("osv"))
        // Without embedded rule metadata, only the reference decoder stub reads manifests.
        .env("PAIKATA_DECODE_BIN", root.join("paikata-decode"))
        .env("FIXTURES", fs::canonicalize("fixtures/json").unwrap())
        .current_dir(root)
        .args(args)
        .args(["--out", name, "--target", "fixture"]);
    if args.first() == Some(&"image") {
        cmd.env("TRIVY_BIN", root.join("trivy"));
    }
    let output = cmd.output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(i32::from(args.contains(&"--fail-on"))),
        "{name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    findings(&out, failed)
}

/// Publishes the recorded advisories, with an unreadable one if the archive should be `broken`.
fn publish_advisories(root: &Path, broken: bool) {
    let recorded = read(Path::new("fixtures/json/osv.json"));
    let records = recorded.as_array().unwrap().iter().map(Value::to_string);
    let broken = broken.then(|| "{SENTINEL".to_owned());
    fs::create_dir_all(root.join("feed/npm")).unwrap();
    let file = fs::File::create(root.join("feed/npm/all.zip")).unwrap();
    let mut archive = zip::ZipWriter::new(file);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (i, record) in broken.into_iter().chain(records).enumerate() {
        archive.start_file(format!("{i}.json"), options).unwrap();
        archive.write_all(record.as_bytes()).unwrap();
    }
    archive.finish().unwrap();
}

/// Serves the published archives as OSV's own host, behind a proxy.
fn serve_advisories(root: &Path) -> String {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let host = "osv-vulnerabilities.storage.googleapis.com";
    let created = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args(["-subj", "/CN=fixture", "-addext"])
        .arg(format!("subjectAltName=DNS:{host}"))
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .args(["-keyout", "key.pem", "-out", "cert.pem"])
        .current_dir(root)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&created.stderr);
    assert!(created.status.success(), "{error}");
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(root.join("cert.pem")).unwrap()],
            PrivateKeyDer::from_pem_file(root.join("key.pem")).unwrap(),
        )
        .unwrap();
    let config = std::sync::Arc::new(config);
    let feed = root.join("feed");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    fn head(stream: &mut impl Read) -> std::io::Result<String> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            head.extend(byte);
        }
        Ok(String::from_utf8(head).unwrap())
    }
    let answer = move |mut stream: TcpStream| -> std::io::Result<()> {
        assert!(head(&mut stream)?.starts_with(&format!("CONNECT {host}:443 ")));
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
        let tls = rustls::ServerConnection::new(config.clone()).unwrap();
        let mut stream = rustls::StreamOwned::new(tls, stream);
        while let Ok(request) = head(&mut stream) {
            let mut words = request.split(' ');
            let (method, path) = (words.next().unwrap(), words.next().unwrap());
            let body = fs::read(feed.join(&path[1..]))?;
            let crc = !body.iter().fold(!0u32, |crc, byte| {
                (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
                    (crc >> 1) ^ (0x82F6_3B78 * (crc & 1))
                })
            });
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nx-goog-hash: crc32c={}\r\nContent-Length: {}\r\n\r\n",
                base64(crc),
                body.len()
            )?;
            if method == "GET" {
                stream.write_all(&body)?;
            }
            stream.flush()?;
        }
        Ok(())
    };
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = answer(stream.unwrap());
        }
    });
    proxy
}

fn base64(crc: u32) -> String {
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits = u64::from(crc) << 4;
    let digit = |i| char::from(digits[(bits >> (6 * i)) as usize & 63]);
    (0..6).rev().map(digit).chain(['=', '=']).collect()
}

fn package_findings(rows: &[Value]) -> Vec<Value> {
    rows.iter()
        .filter(|row| {
            matches!(
                row["scope"].as_str(),
                Some("deps:fixture" | "license:fixture" | "eol:fixture")
            )
        })
        .cloned()
        .map(|mut row| {
            row.as_object_mut().unwrap().remove("reachability");
            if let Some(upgrade) = row.get_mut("upgrade").and_then(Value::as_object_mut) {
                upgrade.remove("manifest_compatibility");
            }
            row
        })
        .collect()
}

fn deployed_images(root: &Path) {
    let digest = "sha256:ac1ec37853fb545ebb08e0e2f1b21bd8cf8cd13215d49b1e28b8298b71876b9a";
    let key = format!("fixture/{digest}");
    let pods = json!({"kind":"PodList","items":[
        {"metadata":{"namespace":"demo","name":"one"},
         "spec":{"containers":[{"name":"app","env":[{"name":"private","value":"SENTINEL"}]}],
                 "initContainers":[{"name":"setup"}],"ephemeralContainers":[{"name":"debug"}]},
         "status":{"containerStatuses":[{"name":"app","imageID":format!("docker-pullable://invalid/app@{digest}")}],
                   "initContainerStatuses":[{"name":"setup","imageID":format!("containerd://{digest}")}],
                   "ephemeralContainerStatuses":[{"name":"debug","imageID":digest}]}},
        {"metadata":{"namespace":"demo","name":"two"},"spec":{"containers":[{"name":"app"}]},
         "status":{"containerStatuses":[{"name":"app","imageID":digest}]}}
    ]});
    fs::write(root.join("pods.json"), pods.to_string()).unwrap();
    let command = ["deployed", "pods.json", "--sbom", "image/sbom.cdx.json"];
    let deployed = replay(root, "deployed", &command, &[]);
    let inventory = read(&root.join("deployed/findings.json"));
    assert_eq!(
        inventory["deployments"][&key],
        json!([
            "demo/one/app",
            "demo/one/debug",
            "demo/one/setup",
            "demo/two/app"
        ])
    );
    let sarif = read(&root.join("deployed/findings.sarif"));
    assert_eq!(
        sarif["runs"][0]["properties"]["deployments"],
        inventory["deployments"]
    );
    for doc in [inventory, sarif] {
        assert!(!doc.to_string().contains("SENTINEL"));
    }
    let mut scoped = Command::new(env!("CARGO_BIN_EXE_paikata"));
    scoped
        .env_clear()
        .env("CURL_BIN", root.join("curl"))
        .env("PATH", root)
        .env("FIXTURES", fs::canonicalize("fixtures/json").unwrap())
        .current_dir(root)
        .args([
            "sbom",
            "image/sbom.cdx.json",
            "--target",
            &key,
            "--out",
            "scoped",
        ]);
    assert!(scoped.output().unwrap().status.success());
    assert_eq!(deployed, findings(&root.join("scoped"), &[]));

    let mut partial = pods.clone();
    let unknown = format!("sha256:{}", "a".repeat(64));
    partial["items"][1]["status"]["containerStatuses"][0]["imageID"] = json!(unknown);
    fs::write(root.join("pods.json"), partial.to_string()).unwrap();
    let missing = |id: &str| {
        vec![
            format!("image:fixture/{id}"),
            format!("license:fixture/{id}"),
            format!("eol:fixture/{id}"),
            "deployed:fixture".into(),
        ]
    };
    let failed = missing(&unknown);
    assert_eq!(
        deployed,
        replay(
            root,
            "missing",
            &command,
            &failed.iter().map(String::as_str).collect::<Vec<_>>()
        )
    );
    partial["items"][1]["status"]["containerStatuses"][0]["imageID"] = json!("fixture:latest");
    fs::write(root.join("pods.json"), partial.to_string()).unwrap();
    assert_eq!(
        deployed,
        replay(root, "tag", &command, &["deployed:fixture"])
    );
    fs::write(root.join("pods.json"), pods.to_string()).unwrap();
    fs::copy(
        root.join("image/sbom.cdx.json"),
        root.join("other.cdx.json"),
    )
    .unwrap();
    let failed = missing(digest);
    let mut ambiguous = command.to_vec();
    ambiguous.extend(["--sbom", "other.cdx.json"]);
    assert!(
        replay(
            root,
            "ambiguous",
            &ambiguous,
            &failed.iter().map(String::as_str).collect::<Vec<_>>()
        )
        .is_empty()
    );
}

/// `tests/web/server.py` for the recorded `fixture` site, which `paikata web` crawls.
fn serve_fixture_site() {
    let listener = TcpListener::bind("127.0.0.1:8081").expect("port 8081 for the web fixture");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || serve(stream));
        }
    });
}

fn serve(stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut out = stream;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let target = line.split(' ').nth(1).unwrap_or_default().to_string();
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                break;
            }
        }
        let quoted: String = target
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                    char::from(b).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect();
        let file = Path::new("tests/web/sites/fixture").join(format!("{quoted}.http"));
        let data = match fs::read(file) {
            Ok(raw) => {
                let split = raw.windows(2).position(|w| w == b"\n\n").unwrap();
                let body = &raw[split + 2..];
                let head = String::from_utf8_lossy(&raw[..split]).replace('\n', "\r\n");
                let mut data =
                    format!("{head}\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
                data.extend_from_slice(body);
                data
            }
            Err(_) => b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nNot Found".to_vec(),
        };
        if out.write_all(&data).is_err() {
            return;
        }
    }
}

fn imported_web(root: &Path, web: &[Value]) {
    let mut saved = read(Path::new("fixtures/json/web.json"));
    saved["site"][0]["alerts"][0]["instances"] =
        json!([{"uri":"/?token=SENTINEL","evidence":"SENTINEL"}]);
    saved["site"].as_array_mut().unwrap().insert(
        0,
        json!({
            "@name":"https://other.invalid", "alerts":[{"alert":"SENTINEL"}]
        }),
    );
    let file = root.join("zap.json");
    fs::write(&file, saved.to_string()).unwrap();
    let import = ["web", "http://127.0.0.1:8081/", "--zap-report", "zap.json"];
    assert_eq!(replay(root, "import", &import, &[]), web);
    for name in ["findings.json", "findings.sarif"] {
        assert_eq!(
            fs::read(root.join("web").join(name)).unwrap(),
            fs::read(root.join("import").join(name)).unwrap()
        );
    }
    saved["site"][1]["alerts"][0]["alertRef"] = json!("SENTINEL");
    fs::write(&file, saved.to_string()).unwrap();
    let partial = replay(root, "partial-web", &import, &["web:fixture"]);
    assert_eq!(partial.len(), 2);
    assert!(partial.iter().all(|f| web.contains(f)));
    saved["site"][0]["@name"] = saved["site"][1]["@name"].clone();
    fs::write(&file, saved.to_string()).unwrap();
    assert!(replay(root, "ambiguous-web", &import, &["web:fixture"]).is_empty());
    fs::remove_file(&file).unwrap();
    assert!(replay(root, "missing-web", &import, &["web:fixture"]).is_empty());
    std::os::unix::fs::symlink(fs::canonicalize("fixtures/json/web.json").unwrap(), &file).unwrap();
    assert!(replay(root, "linked-web", &import, &["web:fixture"]).is_empty());
}

#[test]
fn recorded_findings_survive_job_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // The recorded findings cover only the event interpolation.
    let workflow = root.join("sample.yml");
    let sample = fs::read_to_string("fixtures/repo/.github/workflows/sample.yml").unwrap();
    let pinned = sample.replace(
        "actions/github-script@v7",
        "actions/github-script@0000000000000000000000000000000000000001",
    );
    assert_ne!(sample, pinned);
    fs::write(&workflow, pinned).unwrap();
    let script = include_str!("replay.sh")
        .replace("@REVISION@", REVISION)
        .replace("@WORKFLOW@", workflow.to_str().unwrap());
    for tool in ["git", "trivy", "paikata-trivy", "paikata-decode", "curl"] {
        let path = root.join(tool);
        fs::write(&path, &script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    publish_advisories(root, false);
    fs::write(root.join("proxy"), serve_advisories(root)).unwrap();
    fs::create_dir_all(root.join("checkout/.git")).unwrap();
    fs::write(root.join("checkout/Dockerfile"), "FROM scratch").unwrap();
    fs::write(
        root.join("checkout/example.env"),
        "\nAKIAQ3EGRIP5TBCWH7KD\n",
    )
    .unwrap();
    let packages = json!({
        "node_modules/atez":{"version":"1.0.0"}, "node_modules/lodash":{"version":"4.17.10"}
    });
    let recorded = json!({"lockfileVersion":3, "packages":packages}).to_string();
    let lock = root.join("checkout/package-lock.json");
    for path in [&lock, &root.join("package-lock.json")] {
        fs::write(path, &recorded).unwrap();
    }
    let workflows = root.join("checkout/.github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    fs::copy(&workflow, workflows.join("sample.yml")).unwrap();
    fs::write(root.join("fixture.bundle"), "").unwrap();
    let scan = replay(root, "local", &["scan", "checkout"], &[]);
    let chart = root.join("checkout/broken/Chart.yaml");
    fs::create_dir(chart.parent().unwrap()).unwrap();
    fs::write(&chart, "name: broken\n").unwrap();
    assert_eq!(
        replay(root, "helm", &["scan", "checkout"], &["iac:fixture"]),
        scan
    );
    let json = read(&root.join("helm/findings.json"));
    let sarif = read(&root.join("helm/findings.sarif"));
    assert_eq!(json["skipped_scopes"], json!(["iac:fixture"]));
    assert_eq!(
        json["configuration_issues"],
        json!([{"file":"broken/Chart.yaml","code":"skipped_helm_chart"}])
    );
    assert_eq!(
        sarif["runs"][0]["properties"]["configuration_issues"],
        json["configuration_issues"]
    );
    fs::remove_file(chart).unwrap();
    for file in ["native.yaml", "other.yaml"] {
        fs::write(root.join("checkout").join(file), "").unwrap();
    }
    assert_eq!(replay(root, "mixed", &["scan", "checkout"], &[]), scan);
    let large = root.join("checkout/large.py");
    fs::write(&large, vec![b' '; 64 * 1024]).unwrap();
    assert_eq!(replay(root, "parallel", &["scan", "checkout"], &[]), scan);
    fs::remove_file(large).unwrap();
    for file in ["native.yaml", "other.yaml"] {
        fs::remove_file(root.join("checkout").join(file)).unwrap();
    }
    let lodash = scan.iter().find(|f| f["scope"] == "deps:fixture").unwrap();
    assert_eq!(lodash["reachability"], json!({"level":"unknown"}));
    assert_eq!(
        lodash["dependency"],
        json!({"kind":"direct","path":["lodash@4.17.10"]})
    );
    assert_eq!(
        lodash["upgrade"],
        json!({"version":"4.17.21","advisories":3,"manifest_compatibility":"unknown"})
    );
    assert!(lodash["remediation"].as_str().unwrap().contains("4.17.21"));
    assert!(
        scan.iter()
            .filter(|f| f["scope"] == "deps:fixture")
            .all(|f| f["upgrade"] == lodash["upgrade"])
    );
    let manifest = root.join("checkout/package.json");
    for (range, status, guidance) in [
        ("^4.17.10", "in_range", "declared range accepts"),
        (
            "4.17.10",
            "manifest_change_required",
            "Change the declared range",
        ),
    ] {
        let declarations = json!({"dependencies":{"lodash":range}});
        fs::write(&manifest, declarations.to_string()).unwrap();
        let mut packages = packages.clone();
        packages[""] = declarations;
        let declared = json!({"lockfileVersion":3, "packages":packages});
        fs::write(&lock, declared.to_string()).unwrap();
        let mut rows = replay(root, status, &["scan", "checkout"], &[]);
        for (row, original) in rows.iter_mut().zip(&scan) {
            if row["scope"] == "deps:fixture" {
                assert_eq!(row["upgrade"]["manifest_compatibility"], status);
                assert!(row["remediation"].as_str().unwrap().contains(guidance));
                let upgrade = row["upgrade"].as_object_mut().unwrap();
                assert_eq!(upgrade.remove("blocking_parents"), Some(json!([])));
                row["upgrade"]["manifest_compatibility"] = json!("unknown");
                row["remediation"] = original["remediation"].clone();
            }
        }
        assert_eq!(rows, scan);
        let recheck = replay(
            root,
            &format!("check-{status}"),
            &["sbom", &format!("{status}/sbom.cdx.json")],
            &[],
        );
        assert_eq!(recheck, package_findings(&scan));
    }
    fs::remove_file(manifest).unwrap();
    fs::write(&lock, &recorded).unwrap();
    fs::write(root.join("fail-upgrade"), "").unwrap();
    let partial = replay(
        root,
        "no-upgrade",
        &["sbom", "local/sbom.cdx.json"],
        &["remediation:fixture"],
    );
    assert_eq!(partial.len(), package_findings(&scan).len());
    assert!(
        partial
            .iter()
            .any(|f| f["fingerprint"] == lodash["fingerprint"] && f.get("upgrade").is_none())
    );
    fs::remove_file(root.join("fail-upgrade")).unwrap();
    publish_advisories(root, true);
    let partial = replay(
        root,
        "osv-partial",
        &["scan", "checkout"],
        &["malware:fixture", "deps:fixture", "remediation:fixture"],
    );
    assert_eq!(partial.len(), scan.len());
    assert!(partial.iter().all(|f| f.get("upgrade").is_none()));
    assert!(
        !serde_json::to_string(&partial)
            .unwrap()
            .contains("SENTINEL")
    );
    publish_advisories(root, false);
    fs::remove_dir_all(root.join("osv")).unwrap();
    assert_eq!(replay(root, "again", &["scan", "checkout"], &[]), scan);
    fs::write(root.join("cached-only"), "").unwrap();
    let hosted = replay(
        root,
        "hosted",
        &["run", "acme/demo", REVISION, "--bundle", "fixture.bundle"],
        &[],
    );
    fs::remove_file(root.join("cached-only")).unwrap();
    assert_eq!(hosted, scan);
    let nested = replay(root, "checkout/reports", &["scan", "checkout"], &[]);
    assert_eq!(nested, scan);
    for file in ["findings.json", "findings.sarif"] {
        assert_eq!(
            fs::read(root.join("local").join(file)).unwrap(),
            fs::read(root.join("checkout/reports").join(file)).unwrap()
        );
    }
    fs::remove_dir_all(root.join("checkout/reports")).unwrap();
    fs::write(root.join("fail-convert"), "").unwrap();
    assert_eq!(replay(root, "fallback", &["scan", "checkout"], &[]), scan);
    fs::remove_file(root.join("fail-convert")).unwrap();
    let gated = replay(
        root,
        "gated",
        &["scan", "checkout", "--fail-on", "high"],
        &[],
    );
    assert_eq!(gated, scan);

    let mut enriched = replay(root, "enriched", &["scan", "checkout", "--enrich"], &[]);
    let cve = enriched
        .iter_mut()
        .find(|f| f["rule_id"] == "CVE-2019-10744")
        .unwrap()
        .as_object_mut()
        .unwrap();
    assert_eq!(cve.remove("epss"), Some(json!(0.03878)));
    assert_eq!(cve.remove("kev"), Some(json!(false)));
    assert_eq!(enriched, scan);

    let large = root.join("checkout/large.rs");
    fs::write(&large, "#".repeat(1_000_001)).unwrap();
    let partial = replay(root, "partial", &["scan", "checkout"], &["sast:fixture"]);
    assert_eq!(partial, scan);
    fs::remove_file(large).unwrap();

    let inventory = replay(root, "inventory", &["sbom", "checkout"], &[]);
    assert!(inventory.is_empty());
    fs::remove_dir_all(root.join("checkout")).unwrap();
    for from in ["local", "hosted", "inventory"] {
        let recheck = replay(
            root,
            &format!("check-{from}"),
            &["sbom", &format!("{from}/sbom.cdx.json")],
            &[],
        );
        assert_eq!(recheck, package_findings(&scan));
    }
    let image = replay(root, "image", &["image", "fixture:local"], &[]);
    let recheck = replay(root, "check-image", &["sbom", "image/sbom.cdx.json"], &[]);
    assert_eq!(recheck, image);
    deployed_images(root);
    let cluster = replay(
        root,
        "cluster",
        &["cluster", "--kubeconfig", "fixture.bundle"],
        &[],
    );
    serve_fixture_site();
    let web = replay(root, "web", &["web", "http://127.0.0.1:8081"], &[]);
    imported_web(root, &web);
    let mut baseline: Vec<_> = [scan, image, cluster, web]
        .into_iter()
        .flatten()
        .map(|f| {
            format!(
                "{} {} {} {}",
                f["scope"].as_str().unwrap(),
                f["rule_id"].as_str().unwrap(),
                f["severity"].as_str().unwrap(),
                f["fingerprint"].as_str().unwrap()
            )
        })
        .collect();
    baseline.sort();
    let expected: Vec<_> = include_str!("findings.txt").lines().collect();
    for line in &expected {
        assert!(
            baseline.iter().any(|entry| entry == line),
            "missing or changed finding: {line}"
        );
    }
    assert_eq!(
        baseline, expected,
        "unexpected new finding; review tests/findings.txt"
    );
}
