use super::{Job, bundle::MAX_BYTES};
use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use gix::protocol::transport::{
    client::Capabilities,
    packetline::{
        PacketLineRef,
        decode::{PacketLineOrWantedSize, hex_prefix},
    },
};
use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, Write},
    time::{Duration, Instant},
};
use ureq::{Agent, http::HeaderValue};

const ADVERTISEMENT: &str = "application/x-git-upload-pack-advertisement";
const RESULT: &str = "application/x-git-upload-pack-result";

fn packet<'a>(input: &mut impl Read, buf: &'a mut Vec<u8>) -> Result<&'a [u8]> {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    match hex_prefix(&prefix)? {
        PacketLineOrWantedSize::Line(PacketLineRef::Flush) => Ok(&[]),
        PacketLineOrWantedSize::Wanted(n) if n <= 65516 => {
            buf.resize(n.into(), 0);
            input.read_exact(buf)?;
            Ok(buf)
        }
        _ => bail!("invalid upload-pack packet"),
    }
}

fn capabilities(mut input: &[u8]) -> Result<Capabilities> {
    let mut buf = Vec::new();
    ensure!(packet(&mut input, &mut buf)?.trim_ascii_end() == b"# service=git-upload-pack");
    ensure!(packet(&mut input, &mut buf)?.is_empty());
    let first = packet(&mut input, &mut buf)?;
    let (caps, end) = Capabilities::from_bytes(first.strip_suffix(b"\n").unwrap_or(first))?;
    for cap in caps.iter().filter(|c| c.name() == "object-format") {
        ensure!(cap.value().is_some_and(|v| v == "sha1"));
    }
    let mut line = &first[..end];
    loop {
        ensure!(
            line.len() > 41 && line[40] == b' ' && line[..40].iter().all(u8::is_ascii_hexdigit)
        );
        ensure!(!line.contains(&0));
        line = packet(&mut input, &mut buf)?;
        if line.is_empty() {
            break;
        }
    }
    ensure!(input.is_empty());
    Ok(caps)
}

fn request(job: &Job, caps: &Capabilities) -> String {
    let mut body = String::new();
    let head = &job.source.commit;
    let base = job.diff_base.as_ref().or(job.history_base.as_ref());
    for id in std::iter::once(head).chain(base.filter(|id| !id.eq_ignore_ascii_case(head))) {
        let mut line = format!("want {}", id.to_ascii_lowercase());
        if body.is_empty() {
            for name in ["ofs-delta", "side-band-64k", "no-progress"] {
                if caps.contains(name) {
                    line.push(' ');
                    line.push_str(name);
                }
            }
        }
        body.push_str(&format!("{:04x}{line}\n", line.len() + 5));
    }
    body.push_str("00000009done\n");
    body
}

fn fetch(job: &Job, token: &str, timeout: u64) -> Result<File> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(timeout))
        .context("invalid timeout")?;
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .context("fetch timeout")
    };
    let agent = Agent::config_builder()
        .tls_config(crate::tool::tls_config(job.github_ca_cert.as_deref())?)
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .build()
        .new_agent();
    let url = format!("https://{}/{}.git", job.source.host, job.source.repository);
    let basic = STANDARD.encode(format!("x-access-token:{token}"));
    let mut auth = HeaderValue::from_str(&format!("Basic {basic}"))?;
    auth.set_sensitive(true);
    let response = agent
        .get(format!("{url}/info/refs?service=git-upload-pack"))
        .header("Authorization", auth.clone())
        .header("Accept", ADVERTISEMENT)
        .config()
        .timeout_global(Some(remaining()?))
        .build()
        .call()?;
    ensure!(response.status() == 200 && response.body().mime_type() == Some(ADVERTISEMENT));
    let refs = response
        .into_body()
        .into_with_config()
        .limit(16 << 20)
        .read_to_vec()?;
    let caps = capabilities(&refs)?;
    let limit = MAX_BYTES - refs.len() as u64;
    drop(refs);
    let response = agent
        .post(format!("{url}/git-upload-pack"))
        .header("Authorization", auth)
        .header("Accept", RESULT)
        .header("Content-Type", "application/x-git-upload-pack-request")
        .config()
        .timeout_global(Some(remaining()?))
        .build()
        .send(request(job, &caps))?;
    ensure!(response.status() == 200 && response.body().mime_type() == Some(RESULT));
    let mut input = BufReader::new(
        response
            .into_body()
            .into_with_config()
            .limit(limit)
            .reader(),
    );
    let mut buf = Vec::new();
    ensure!(matches!(packet(&mut input, &mut buf)?, b"NAK\n" | b"NAK"));
    let mut file = tempfile::tempfile()?;
    if caps.contains("side-band-64k") {
        loop {
            remaining()?;
            match packet(&mut input, &mut buf)? {
                [] => break,
                [1, data @ ..] => file.write_all(data)?,
                [2, ..] => (),
                _ => bail!("upload-pack failed"),
            }
        }
        ensure!(input.read(&mut [0])? == 0);
    } else {
        io::copy(&mut input, &mut file)?;
    }
    ensure!(file.stream_position()? >= 32);
    file.rewind()?;
    let mut magic = [0; 4];
    file.read_exact(&mut magic)?;
    ensure!(&magic == b"PACK");
    file.rewind()?;
    remaining()?;
    Ok(file)
}

pub(super) fn connected(
    repo: &gix::Repository,
    tips: impl Iterator<Item = gix::ObjectId>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    use gix::objs::Kind;
    use gix::validate::path::{component, component::Mode};
    let mut pending: Vec<_> = tips.map(|id| (id, Kind::Commit)).collect();
    let mut seen = std::collections::HashSet::new();
    while let Some((id, kind)) = pending.pop() {
        ensure!(
            !stop.load(std::sync::atomic::Ordering::Relaxed),
            crate::Reason::Timeout
        );
        if !seen.insert((id, kind)) {
            continue;
        }
        match kind {
            Kind::Commit => {
                let commit = repo.find_commit(id)?;
                commit.decode()?;
                pending.push((commit.tree_id()?.detach(), Kind::Tree));
                pending.extend(commit.parent_ids().map(|p| (p.detach(), Kind::Commit)));
            }
            Kind::Tree => {
                let tree = repo.find_tree(id)?;
                let mut names = std::collections::HashSet::new();
                for entry in tree.iter() {
                    let entry = entry?.detach();
                    let mode = entry.mode;
                    component(
                        entry.filename,
                        mode.is_link().then_some(Mode::Symlink),
                        Default::default(),
                    )?;
                    ensure!(names.insert(entry.filename), "duplicate tree entry");
                    if !mode.is_commit() {
                        pending.push((
                            entry.oid.to_owned(),
                            if mode.is_tree() {
                                Kind::Tree
                            } else {
                                Kind::Blob
                            },
                        ));
                    }
                }
            }
            Kind::Blob => ensure!(repo.find_header(id)?.kind() == kind),
            Kind::Tag => bail!("expected a commit"),
        }
    }
    Ok(())
}

pub(super) fn pack(job: &Job, token: &str, timeout: u64) -> Result<File> {
    fetch(job, token, timeout).map_err(|_| anyhow::anyhow!("GitHub fetch failed"))
}
