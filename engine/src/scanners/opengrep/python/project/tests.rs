use super::super::{REDIRECT, RESPONSE};
use super::*;
use serde_json::json;
use std::time::Duration;

fn check(files: &[(&str, &str)], rows: Vec<Value>) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut project = Project::default();
    let root = Path::new("/fixture");
    let mut data = json!({"paths":{"scanned":[]},"results":rows});
    for &(path, src) in files {
        let path = Path::new(path);
        data["paths"]["scanned"]
            .as_array_mut()
            .unwrap()
            .push(json!(root.join(path)));
        let doc = super::super::Trees::default().parse(src, deadline);
        if let Some(module) = Module::collect(path, src, doc.parsed().unwrap()) {
            project.insert(path, src.len(), module);
        }
    }
    if !data["results"].as_array().unwrap().is_empty() {
        let mut partial = data.clone();
        project.finish(root, &mut partial, deadline, false).unwrap();
        assert!(
            data["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| partial["results"].as_array().unwrap().contains(row))
        );
    }
    project.finish(root, &mut data, deadline, true).unwrap();
    data["results"].as_array().unwrap().clone()
}

#[test]
fn arguments_and_returns_stay_at_their_call_sites() {
    let helpers = "from django.shortcuts import redirect
def passthrough(x): return x
def go(value): return redirect(value)
";
    let view = "from .helpers import go as send, passthrough as copy
from django.shortcuts import redirect
def f(request):
    clean = copy('/')
    dest = copy(request.GET['next'])
    send(value=dest)
    send(value=dest)
    redirect(clean)
    café = 1; return redirect(dest)
";
    let rows = check(
        &[("app/view.py", view), ("app/helpers.py", helpers)],
        vec![],
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["path"], "/fixture/app/helpers.py");
    assert_eq!(rows[0]["start"]["line"], 3);
    assert_eq!(rows[1]["path"], "/fixture/app/view.py");
    assert_eq!(rows[1]["start"]["offset"], view.rfind("dest").unwrap());
    assert_eq!(rows[1]["start"]["line"], 9);
    assert_eq!(
        rows[1]["start"]["col"],
        "    café = 1; return redirect(".len() + 1
    );
    assert!(check(&[("app/view.py", view)], vec![]).is_empty());
}

#[test]
fn django_binds_only_named_captures_and_checks_the_same_value_and_context() {
    let urls = "from django.urls import path as route
from shop.views import go as view
urlpatterns=[route('go/<path:dest>/<int:pk>/', view)]";
    let views = "from django.shortcuts import redirect
from django.http import HttpResponse
from django.utils.http import url_has_allowed_host_and_scheme as allowed
from html import escape
def go(request,dest,pk,other):
    redirect(pk)
    redirect(other)
    if allowed(dest, allowed_hosts={'example.invalid'}):
        redirect(dest)
        HttpResponse(dest)
    HttpResponse(escape(dest))
    if not allowed(dest, allowed_hosts={'example.invalid'}):
        print('ignored')
    redirect(dest)
    if dest not in ('/', '/ok'):
        return '/'
    redirect(dest)
    dest = other
    redirect(dest)";
    let rows = check(&[("shop/urls.py", urls), ("shop/views.py", views)], vec![]);
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .any(|r| r["check_id"] == RESPONSE && r["start"]["line"] == 10)
    );
    assert!(
        rows.iter()
            .any(|r| r["check_id"] == REDIRECT && r["start"]["line"] == 14)
    );
    assert!(check(&[("shop/views.py", views)], vec![]).is_empty());
}

#[test]
fn fastapi_nested_dependencies_and_validated_returns() {
    let deps = "from fastapi import Header, Depends
def read(x: str = Header()): return x
def nested(x = Depends(read)): return x
def fixed(): return '/'
def typed(x: int): return x
def cycle(x=Depends(cycle)): return x";
    let route = "from fastapi import FastAPI, Depends as inject
from typing_extensions import Annotated
from deps import nested, fixed, typed, cycle
from fastapi.responses import RedirectResponse
api = FastAPI()
@api.get('/')
async def go(dest: Annotated[str, inject(nested)], safe = inject(fixed), num = inject(typed), uncertain = inject(cycle)):
    RedirectResponse(dest)
    RedirectResponse(safe)
    RedirectResponse(num)
    RedirectResponse(uncertain)
";
    let matches = |name: &str| {
        let start = route.rfind(name).unwrap();
        json!({"path":"/fixture/api.py","check_id":REDIRECT,"start":{"offset":start},"end":{"offset":start+name.len()}})
    };
    let files = [("api.py", route), ("deps.py", deps)];
    let rows = check(
        &files,
        vec![matches("safe"), matches("num"), matches("uncertain")],
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], matches("uncertain"));
    assert_eq!(rows[1]["start"]["line"], 8);
    assert_eq!(check(&files, vec![matches("dest")]), [matches("dest")]);
    for alternate in [
        format!("{deps}\nif configured:\n    fixed = read"),
        deps.replace(
            "def fixed(): return '/'",
            "def fixed(x: str):\n    v = '/'\n    print(v := x)\n    return v",
        ),
    ] {
        let rows = check(
            &[("api.py", route), ("deps.py", &alternate)],
            vec![matches("safe")],
        );
        assert!(rows.contains(&matches("safe")));
    }
}

#[test]
fn shadowed_helpers_and_ambiguous_modules_do_not_link() {
    let helper = "from django.shortcuts import redirect
def go(x):return redirect(x)";
    let view = "from handlers import go
def f(request,go):return go(request.GET['next'])";
    assert!(check(&[("handlers.py", helper), ("view.py", view)], vec![]).is_empty());
    let direct = "from handlers import go
def f(request):return go(request.GET['next'])";
    assert!(
        check(
            &[
                ("handlers.py", helper),
                ("handlers/__init__.py", helper),
                ("view.py", direct)
            ],
            vec![]
        )
        .is_empty()
    );
}

#[test]
fn supported_sinks_use_their_existing_rules_and_argument_ranges() {
    let source = "from handlers import use_value
def f(request): use_value(request.GET['field'])";
    let helpers = "import httpx
import os
import sqlalchemy
import subprocess
from django.http import HttpResponse
from django.shortcuts import redirect
from jinja2 import Template
def use_value(arg):
    open(arg)
    eval(arg)
    os.system(arg)
    sqlalchemy.text(arg)
    httpx.get(arg)
    redirect(arg)
    HttpResponse(arg)
    Template(arg)
    open('fixed')
    httpx.get('https://example.invalid/', params=arg)
    subprocess.run(arg, shell=False)
    redirect('/home')
";
    let rows = check(&[("view.py", source), ("handlers.py", helpers)], vec![]);
    let rules = [
        super::super::PATH,
        super::super::CODE,
        super::super::COMMAND,
        super::super::SQL,
        super::super::SSRF,
        REDIRECT,
        RESPONSE,
        super::super::TEMPLATE,
    ];
    assert_eq!(rows.len(), rules.len());
    for (i, rule) in rules.iter().enumerate() {
        let row = rows.iter().find(|r| r["check_id"] == *rule).unwrap();
        assert_eq!(row["start"]["line"], i + 9);
        let start = row["start"]["offset"].as_u64().unwrap() as usize;
        assert_eq!(row["end"]["offset"], start + 3);
        assert!(helpers[start..].starts_with("arg"));
    }
}

#[test]
fn exhausted_project_does_not_clear_existing_results() {
    let mut project = Project::default();
    project.insert(Path::new("one.py"), 17 * 1024 * 1024, Module::default());
    let mut data = json!({"results":[{"check_id":REDIRECT}]});
    assert!(
        project
            .finish(Path::new("/fixture"), &mut data, Instant::now(), true)
            .is_err()
    );
    assert_eq!(data["results"][0]["check_id"], REDIRECT);
}
