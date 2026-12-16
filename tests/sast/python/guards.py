import os
import sqlite3
import subprocess

from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme
from flask import Flask, abort, request, send_file

app = Flask(__name__)
BASE = "/srv/reports"
SORT_COLUMNS = {"name", "created_at"}
TOOLS = ("convert", "identify")


@app.route("/users")
def users():
    sort = request.args.get("sort", "name")
    db = sqlite3.connect("app.db")
    if sort not in SORT_COLUMNS:
        abort(400)
    # ok: python-sql-injection
    db.execute(f"SELECT * FROM users ORDER BY {sort}")
    order = request.args.get("order")
    if order in ("asc", "desc"):
        # ok: python-sql-injection
        db.execute(f"SELECT * FROM users ORDER BY name {order}")
    else:
        # ruleid: python-sql-injection
        db.execute(f"SELECT * FROM users ORDER BY name {order}")
    return "ok"


@app.route("/tools")
def tools():
    tool = request.args.get("tool")
    if tool not in TOOLS:
        app.logger.warning("unknown tool")
    # ruleid: python-command-injection
    subprocess.run("run " + tool, shell=True)
    if tool not in TOOLS:
        if request.args.get("strict"):
            abort(400)
    # Opengrep matches the exit nested in the inner if as the guard's last statement.
    # todoruleid: python-command-injection
    subprocess.run("run " + tool, shell=True)
    if not tool or tool not in TOOLS:
        tool = "identify"
    # ok: python-command-injection
    subprocess.run("run " + tool, shell=True)
    # ok: python-command-injection
    subprocess.run("run " + (tool if tool in TOOLS else "identify"), shell=True)
    return "ok"


@app.route("/reports")
def reports():
    path = os.path.realpath(os.path.join(BASE, request.args["name"]))
    if not path.startswith(BASE + os.sep):
        abort(404)
    # ok: python-path-traversal
    return send_file(path)


@app.route("/drafts")
def drafts():
    path = os.path.join(BASE, request.args["name"])
    if not path.startswith(BASE):
        abort(404)
    # ruleid: python-path-traversal
    return send_file(path)


def done(request):
    target = request.GET.get("next")
    if url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        # ok: python-open-redirect
        return HttpResponseRedirect(target)
    # ruleid: python-open-redirect
    return HttpResponseRedirect(target)
