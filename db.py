"""Database layer. Uses PostgreSQL when DATABASE_URL is set (permanent storage
on the live site), otherwise a local SQLite file. All queries are parameterised
(prevents SQL injection)."""
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
DB_FILE = os.environ.get("SQLITE_FILE", "securehire.db")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
USE_PG = DATABASE_URL.startswith("postgresql://")

if USE_PG:
    import psycopg2
    import psycopg2.extras


def _now():
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M")


def _run(sql, args=(), fetch=None):
    """Run one query. fetch: None, 'one', 'all'. Returns rows or rowcount."""
    if USE_PG:
        sql = sql.replace("?", "%s")
        conn = psycopg2.connect(DATABASE_URL)
        try:
            with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(sql, args)
                if fetch == "one":
                    r = cur.fetchone()
                    return dict(r) if r else None
                if fetch == "all":
                    return [dict(r) for r in cur.fetchall()]
                return cur.rowcount
        finally:
            conn.close()
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            cur = conn.execute(sql, args)
            if fetch == "one":
                r = cur.fetchone()
                return dict(r) if r else None
            if fetch == "all":
                return [dict(r) for r in cur.fetchall()]
            return cur.rowcount
    finally:
        conn.close()


def init_db():
    pk = "SERIAL PRIMARY KEY" if USE_PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
    _run(f"""CREATE TABLE IF NOT EXISTS users (
        id {pk},
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TEXT)""")
    _run(f"""CREATE TABLE IF NOT EXISTS checks (
        id {pk},
        user_id INTEGER,
        company TEXT, email TEXT, url TEXT, text TEXT,
        score INTEGER, label TEXT, status TEXT, flags TEXT,
        created_at TEXT)""")


# ---------- users ----------
def create_user(username, password_hash):
    """Return True if created, False if the username is taken."""
    if get_user(username):
        return False
    _run("INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
         (username, password_hash, _now()))
    return True


def get_user(username):
    return _run("SELECT * FROM users WHERE username = ?", (username,), fetch="one")


# ---------- checks / history ----------
def save_check(user_id, company, email, url, text, score, label, status, flags):
    _run("INSERT INTO checks (user_id, company, email, url, text, score, label,"
         " status, flags, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
         (user_id, company, email, url, text[:2000], score, label, status,
          json.dumps(flags), _now()))


def get_history(user_id, status=None, limit=50):
    sql, args = "SELECT * FROM checks WHERE user_id = ?", [user_id]
    if status:
        sql += " AND status = ?"
        args.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    rows = _run(sql, args, fetch="all")
    for d in rows:
        d["flags"] = json.loads(d["flags"] or "[]")
    return rows


def delete_check(user_id, check_id):
    n = _run("DELETE FROM checks WHERE id = ? AND user_id = ?", (check_id, user_id))
    return n > 0
