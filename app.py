"""SecureHire Flask backend."""
import os
from flask import Flask, request, jsonify

import db
import rules
import link_check
import scoring

app = Flask(__name__, static_folder="static", static_url_path="")
db.init_db()


@app.route("/")
def home():
    return app.send_static_file("index.html")


@app.route("/api/check", methods=["POST"])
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

    db.save_check(company, email, url, text, score, label, status, flags)
    return jsonify({"score": score, "label": label, "status": status,
                    "flags": flags,
                    "breakdown": {"rules": rule_score if has_rule_input else None,
                                  "link": link_score}})


@app.route("/api/history")
def history():
    status = request.args.get("status")
    return jsonify(db.get_history(status=status))


@app.route("/api/history/<int:check_id>", methods=["DELETE"])
def delete_history(check_id):
    if db.delete_check(check_id):
        return jsonify({"deleted": check_id})
    return jsonify({"error": "Not found"}), 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
