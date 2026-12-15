import os
import subprocess
import sqlite3

import bleach
import requests
from flask import Flask, jsonify, redirect, render_template, render_template_string, request, send_file
from markupsafe import Markup, escape
from werkzeug.utils import secure_filename

app = Flask(__name__)
# ruleid: flask-hardcoded-secret-key
app.secret_key = "dev-secret-change-me"
# ok: flask-hardcoded-secret-key
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # ruleid: python-command-injection
    out = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    # ok: python-command-injection
    subprocess.run(["ping", "-c", "1", host], check=True)
    # ruleid: python-command-injection
    os.system("nslookup " + request.form["name"])
    # ok: python-command-injection
    os.system("uptime")
    return jsonify(out=out.decode())


@app.route("/calc", methods=["POST"])
def calc():
    # ruleid: python-code-injection
    value = eval(request.json["expr"])
    # ok: python-code-injection
    count = eval(str(int(request.args["n"])))
    return jsonify(value=value, count=count)


@app.route("/users/<name>")
def user(name):
    db = sqlite3.connect("app.db")
    cur = db.cursor()
    # ruleid: python-sql-injection
    cur.execute("SELECT * FROM users WHERE name = '%s'" % request.args["name"])
    query = "SELECT * FROM orders WHERE owner = '" + request.args["owner"] + "'"
    # ruleid: python-sql-injection
    cur.execute(query)
    # ok: python-sql-injection
    cur.execute("SELECT * FROM users WHERE name = ?", (request.args["name"],))
    # ok: python-sql-injection
    cur.execute("SELECT * FROM users LIMIT %d" % int(request.args["limit"]))
    return jsonify(rows=cur.fetchall())


@app.route("/download")
def download():
    # ruleid: python-path-traversal
    return send_file(os.path.join("/srv/files", request.args["file"]))


@app.route("/download-safe")
def download_safe():
    # ok: python-path-traversal
    return send_file(os.path.join("/srv/files", secure_filename(request.args["file"])))


@app.route("/upload", methods=["POST"])
def upload():
    # ruleid: python-path-traversal
    with open("/srv/uploads/" + request.form["filename"], "wb") as fh:
        fh.write(request.data)
    # ok: python-path-traversal
    with open("/srv/uploads/latest.bin", "wb") as fh:
        fh.write(request.data)
    return "", 204


@app.route("/fetch")
def fetch():
    # ruleid: python-ssrf
    page = requests.get(request.args["url"], timeout=5)
    # ok: python-ssrf
    item = requests.get("https://api.example.invalid/items/" + request.args["id"], timeout=5)
    return jsonify(status=page.status_code, item=item.status_code)


@app.route("/login")
def login():
    # ruleid: python-open-redirect
    return redirect(request.args.get("next"))


@app.route("/home")
def home():
    # ok: python-open-redirect
    return redirect("/profile/" + request.args.get("id", ""))


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: python-template-injection
    banner = render_template_string("<h1>Hello " + name + "</h1>")
    # ok: python-template-injection
    page = render_template_string("<h1>Hello {{ name }}</h1>", name=name)
    # ruleid: python-reflected-xss
    return "<p>Hi " + name + "</p>" + banner + page


@app.route("/hello-safe")
def hello_safe():
    name = request.args.get("name", "")
    # ok: python-reflected-xss
    return "<p>Hi " + escape(name) + "</p>"


@app.route("/banner")
def banner():
    # ruleid: python-unsafe-markup
    note = Markup("<b>" + request.args.get("note", "") + "</b>")
    # ok: python-unsafe-markup
    fixed = Markup("<b>{}</b>").format(request.args.get("note", ""))
    # ok: python-unsafe-markup
    cleaned = Markup(bleach.clean(request.args.get("note", "")))
    return render_template("banner.html", note=note, fixed=fixed, cleaned=cleaned)


@app.route("/hello-template")
def hello_template():
    # ok: python-reflected-xss
    return render_template("hello.html", name=request.args.get("name"))


@app.route("/hello-json")
def hello_json():
    # ok: python-reflected-xss
    return {"name": request.args.get("name")}


def local_tool(cmd):
    # ok: python-command-injection
    return subprocess.run(cmd, shell=True, check=False)


if __name__ == "__main__":
    # ruleid: flask-debug-enabled
    app.run(host="127.0.0.1", debug=True)
    # ok: flask-debug-enabled
    app.run(host="127.0.0.1", debug=os.environ.get("FLASK_DEBUG") == "1")
