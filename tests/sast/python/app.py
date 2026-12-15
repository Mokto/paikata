from flask import Flask

app = Flask(__name__)
# ruleid: flask-session-cookie-secure
app.config["SESSION_COOKIE_SECURE"] = False
# ruleid: flask-session-cookie-httponly
app.config["SESSION_COOKIE_HTTPONLY"] = False
# ok: flask-session-cookie-secure
app.config["SESSION_COOKIE_SECURE"] = True
# ok: flask-session-cookie-httponly
app.config["SESSION_COOKIE_HTTPONLY"] = True
