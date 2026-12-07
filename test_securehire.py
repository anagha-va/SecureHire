import rules, link_check, scoring

SCAM = ("URGENT hiring! Work from home, earn Rs 5000 per day. No interview, direct "
        "selection. Pay Rs 999 registration fee. Contact us on WhatsApp.")
REAL = ("We are hiring a Software Engineer Intern. Candidates will be shortlisted "
        "after an online test and two interviews. Stipend as per company policy.")


def test_rules_scam():
    score, flags = rules.check_rules(SCAM, "hr.jobs@gmail.com", "TCS")
    assert score >= 60 and len(flags) >= 5


def test_rules_real():
    score, flags = rules.check_rules(REAL, "careers@tcs.com", "TCS")
    assert score == 0 and flags == []


def test_link_bad():
    score, _ = link_check.check_link("http://tcs-careers-apply.xyz/login")
    assert score >= 60


def test_link_good():
    score, _ = link_check.check_link("https://www.tcs.com/careers")
    assert score == 0


def test_link_empty():
    assert link_check.check_link("") == (None, [])


def test_scoring():
    assert scoring.combine(rules=0, link=0)[1] == "Safe"
    assert scoring.combine(rules=70, link=None)[1] == "High Risk"
    assert scoring.combine(rules=45, link=None)[1] == "Suspicious"
    assert scoring.combine(rules=None, link=25)[1] == "Safe"


def _client():
    import os, tempfile
    os.environ["SQLITE_FILE"] = tempfile.mktemp(suffix=".db")
    import importlib, db, app as app_mod
    importlib.reload(db); importlib.reload(app_mod)
    return app_mod.app.test_client()


def test_auth_flow():
    c = _client()
    assert c.get("/").status_code == 302                      # must log in
    assert c.post("/api/check", json={"text": "x"}).status_code == 401
    r = c.post("/register", data={"username": "anagha", "password": "secret1",
                                  "confirm": "secret1"})
    assert r.status_code == 302
    r = c.post("/register", data={"username": "anagha", "password": "secret1",
                                  "confirm": "secret1"})
    assert b"already taken" in r.data
    r = c.post("/login", data={"username": "anagha", "password": "wrong"})
    assert b"Wrong username or password" in r.data
    r = c.post("/login", data={"username": "anagha", "password": "secret1"})
    assert r.status_code == 302 and c.get("/").status_code == 200


def test_delete_history_per_user():
    c = _client()
    c.post("/register", data={"username": "user1", "password": "secret1", "confirm": "secret1"})
    c.post("/login", data={"username": "user1", "password": "secret1"})
    c.post("/api/check", json={"company": "X", "text": "pay registration fee"})
    rid = c.get("/api/history").get_json()[0]["id"]
    # another user cannot see or delete it
    c2 = c.application.test_client()
    c2.post("/register", data={"username": "user2", "password": "secret1", "confirm": "secret1"})
    c2.post("/login", data={"username": "user2", "password": "secret1"})
    assert c2.get("/api/history").get_json() == []
    assert c2.delete(f"/api/history/{rid}").status_code == 404
    assert c.delete(f"/api/history/{rid}").status_code == 200
    assert c.delete(f"/api/history/{rid}").status_code == 404
