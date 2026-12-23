//! What is added to the matches of one Python file: values followed from file to file, and local
//! classes that only look like the ones a policy names.
use crate::parsers::py::Trees;
use crate::scanners::providers::Match;
use std::{collections::BTreeSet, path::Path, time::Instant};

pub(super) mod project;
mod receivers;
pub(super) use receivers::refine;

const COMMAND: &str = "python-command-injection";
const CODE: &str = "python-code-injection";
const SSRF: &str = "python-ssrf";
const SQL: &str = "python-sql-injection";
const PATH: &str = "python-path-traversal";
const TEMPLATE: &str = "python-template-injection";
const RESPONSE: &str = "python-reflected-xss";
const REDIRECT: &str = "python-open-redirect";
const LOG: &str = "python-sensitive-logging";

/// Summarises a file for `project` and drops matches on unrelated classes.
pub(super) fn link(
    trees: &Trees,
    project: &std::sync::Mutex<project::Project>,
    path: &Path,
    src: &str,
    deadline: Instant,
    keep: &mut BTreeSet<(usize, usize, &'static str)>,
) -> bool {
    trees.analyse(src, deadline, path.ends_with("setup.py"), |doc| {
        let Some(parsed) = doc.parsed() else {
            return false;
        };
        if path.extension().is_some_and(|ext| ext == "py")
            && let Some(module) = project::Module::collect(path, src, parsed)
        {
            project.lock().unwrap().insert(path, src.len(), module);
        }
        if keep.iter().any(|m| receivers::candidate(m.2)) {
            let unrelated = receivers::unrelated(parsed, src);
            keep.retain(|m| !receivers::candidate(m.2) || !unrelated.contains(&(m.0, m.1)))
        }
        true
    })
}

fn policy(name: &str, method: &str) -> Option<&'static str> {
    if matches!(name.rsplit_once('.'), Some(("subprocess", _))) {
        return Some(COMMAND);
    }
    if matches!(
        name,
        "os.system"
            | "os.popen"
            | "os.execl"
            | "os.execlp"
            | "os.execv"
            | "os.execvp"
            | "os.spawnl"
            | "os.spawnlp"
            | "asyncio.create_subprocess_shell"
    ) {
        return Some(COMMAND);
    }
    if matches!(name, "eval" | "exec" | "compile") {
        return Some(CODE);
    }
    if matches!(
        name,
        "urllib.request.urlopen" | "urllib.request.Request" | "urllib3.request"
    ) || matches!(name.rsplit_once('.'), Some(("requests" | "httpx", _))) && http_method(method)
    {
        return Some(SSRF);
    }
    Some(match method {
        "execute" | "executemany" | "executescript" | "exec_driver_sql" | "raw" | "RawSQL"
        | "text" | "read_sql" | "read_sql_query" | "extra" => SQL,
        "open" | "remove" | "unlink" | "rename" | "rmtree" | "copy" | "copyfile" | "move"
        | "send_file" | "FileResponse" | "Path" => PATH,
        "render_template_string" | "Template" | "from_string" => TEMPLATE,
        "make_response" | "Response" | "HttpResponse" | "route" => RESPONSE,
        "redirect"
        | "HttpResponseRedirect"
        | "HttpResponsePermanentRedirect"
        | "RedirectResponse" => REDIRECT,
        "debug" | "info" | "warning" | "warn" | "error" | "exception" | "critical" | "log" => LOG,
        _ => return None,
    })
}

fn http_method(name: &str) -> bool {
    matches!(
        name,
        "get" | "head" | "options" | "post" | "put" | "patch" | "delete" | "request" | "stream"
    )
}

fn sql_receiver(receiver: &str) -> bool {
    let leaf = receiver
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        leaf.as_str(),
        "database" | "session" | "engine" | "tx" | "transaction"
    ) || ["cur", "cursor", "conn", "connection", "db"]
        .iter()
        .any(|suffix| leaf.ends_with(suffix))
}

fn request_field(name: &str) -> bool {
    matches!(
        name,
        "GET"
            | "POST"
            | "body"
            | "COOKIES"
            | "META"
            | "headers"
            | "FILES"
            | "data"
            | "query_params"
            | "args"
            | "form"
            | "values"
            | "json"
            | "cookies"
            | "files"
            | "get_json"
            | "get_data"
            | "path_params"
            | "query"
            | "match_info"
            | "rel_url"
            | "url"
            | "path"
            | "full_path"
    )
}
