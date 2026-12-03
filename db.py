"""SQLite history storage. Uses parameterised queries (prevents SQL injection)."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))

DB_FILE = "securehire.db"


def _conn():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company TEXT, email TEXT, url TEXT, text TEXT,
            score INTEGER, label TEXT, status TEXT, flags TEXT,
            created_at TEXT)""")


def save_check(company, email, url, text, score, label, status, flags):
    with _conn() as c:
        c.execute(
            "INSERT INTO checks (company, email, url, text, score, label, status,"
            " flags, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (company, email, url, text[:2000], score, label, status,
             json.dumps(flags), datetime.now(IST).strftime("%Y-%m-%d %H:%M")))


def get_history(status=None, limit=50):
    sql, args = "SELECT * FROM checks", []
    if status:
        sql += " WHERE status = ?"
        args.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with _conn() as c:
        rows = c.execute(sql, args).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["flags"] = json.loads(d["flags"])
        out.append(d)
    return out


def delete_check(check_id):
    with _conn() as c:
        cur = c.execute("DELETE FROM checks WHERE id = ?", (check_id,))
    return cur.rowcount > 0
