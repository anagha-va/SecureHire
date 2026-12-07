"""SecureHire Flask backend."""
import os
import re
from functools import wraps

from flask import (Flask, request, jsonify, render_template, redirect,
                   url_for, session)
from werkzeug.security import generate_password_hash, check_password_hash

import db
import rules
import link_check
import scoring

app = Flask(__name__, static_folder="static", static_url_path="/static")
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")
db.init_db()

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.]{3,30}$")


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Please log in."}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


# ---------- auth ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or ""
        if not USERNAME_RE.match(username):
            error = "Username must be 3-30 letters, numbers, _ or ."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif password != confirm:
            error = "Passwords do not match."
        elif not db.create_user(username, generate_password_hash(password)):
            error = "That username is already taken."
        else:
            return redirect(url_for("login", registered=1))
    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = db.get_user(username)
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("home"))
        error = "Wrong username or password."
    return render_template("login.html", error=error,
                           registered=request.args.get("registered"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- app ----------
@app.route("/")
@login_required
def home():
    return app.send_static_file("index.html")


@app.route("/api/me")
@login_required
def me():
    return jsonify({"username": session["username"]})


@app.route("/api/check", methods=["POST"])
@login_required
def check():
    data = request.get_json(force=True, silent=True) or {}
    company = (data.get("company") or "").strip()
    email = (data.get("email") or "").strip()
    url = (data.get("url") or "").strip()
    text = (data.get("text") or "").strip()

    if not (text or url):
        return jsonify({"error": "Please enter the job text or a link."}), 400

    rule_score, rule_flags = rules.check_rules(text, email, company)
    link_score, link_flags = link_check.check_link(url)
    has_rule_input = bool(text or email)

    score, label = scoring.combine(
        rules=rule_score if has_rule_input else None, link=link_score)
    status = "Verified" if label == "Safe" else "Suspicious"
    flags = rule_flags + link_flags

    db.save_check(session["user_id"], company, email, url, text, score, label,
                  status, flags)
    return jsonify({"score": score, "label": label, "status": status,
                    "flags": flags,
                    "breakdown": {"rules": rule_score if has_rule_input else None,
                                  "link": link_score}})


@app.route("/api/history")
@login_required
def history():
    status = request.args.get("status")
    return jsonify(db.get_history(session["user_id"], status=status))


@app.route("/api/history/<int:check_id>", methods=["DELETE"])
@login_required
def delete_history(check_id):
    if db.delete_check(session["user_id"], check_id):
        return jsonify({"deleted": check_id})
    return jsonify({"error": "Not found"}), 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
