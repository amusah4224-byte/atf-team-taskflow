import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = os.environ.get("DATABASE_PATH", str(BASE_DIR / "tasks.db"))
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-this-secret")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with get_db() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS lists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            UNIQUE(user_id, name)
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            completed INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )""")

        # Safe migration for databases created by the earlier warmup version.
        columns = [row["name"] for row in db.execute("PRAGMA table_info(tasks)").fetchall()]
        if "list_id" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN list_id INTEGER REFERENCES lists(id) ON DELETE CASCADE")

        users = db.execute("SELECT id FROM users").fetchall()
        for user in users:
            row = db.execute(
                "SELECT id FROM lists WHERE user_id = ? ORDER BY id LIMIT 1", (user["id"],)
            ).fetchone()
            if row is None:
                cur = db.execute(
                    "INSERT INTO lists (user_id, name) VALUES (?, ?)",
                    (user["id"], "My Tasks")
                )
                list_id = cur.lastrowid
            else:
                list_id = row["id"]
            db.execute(
                "UPDATE tasks SET list_id = ? WHERE user_id = ? AND list_id IS NULL",
                (list_id, user["id"])
            )


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf_token")
        submitted = request.form.get("_csrf_token")
        if not token or not submitted or not secrets.compare_digest(token, submitted):
            return "Invalid or expired form token. Refresh the page and try again.", 400


@app.context_processor
def inject_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["_csrf_token"]}


def owned_list(list_id):
    with get_db() as db:
        return db.execute(
            "SELECT id, name FROM lists WHERE id = ? AND user_id = ?",
            (list_id, session["user_id"])
        ).fetchone()


@app.route("/")
def index():
    return redirect(url_for("lists") if "user_id" in session else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not 3 <= len(username) <= 30:
            flash("Username must be between 3 and 30 characters.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        else:
            try:
                with get_db() as db:
                    cur = db.execute(
                        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                        (username, generate_password_hash(password))
                    )
                    user_id = cur.lastrowid
                    db.execute(
                        "INSERT INTO lists (user_id, name) VALUES (?, ?)",
                        (user_id, "My Tasks")
                    )
                session.clear()
                session["user_id"] = user_id
                session["username"] = username
                flash("Account created. Welcome!", "success")
                return redirect(url_for("lists"))
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ? COLLATE NOCASE",
                (username,)
            ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("You are now logged in.", "success")
            return redirect(url_for("lists"))
        flash("Incorrect username or password.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/lists", methods=["GET", "POST"])
@login_required
def lists():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name or len(name) > 60:
            flash("List name must be between 1 and 60 characters.", "error")
        else:
            try:
                with get_db() as db:
                    db.execute("INSERT INTO lists (user_id, name) VALUES (?, ?)",
                               (session["user_id"], name))
                flash("List created.", "success")
            except sqlite3.IntegrityError:
                flash("You already have a list with that name.", "error")
        return redirect(url_for("lists"))

    with get_db() as db:
        user_lists = db.execute("""
            SELECT l.id, l.name, COUNT(t.id) AS task_count,
                   SUM(CASE WHEN t.completed = 0 THEN 1 ELSE 0 END) AS open_count
            FROM lists l LEFT JOIN tasks t ON t.list_id = l.id AND t.user_id = l.user_id
            WHERE l.user_id = ?
            GROUP BY l.id, l.name ORDER BY l.id DESC
        """, (session["user_id"],)).fetchall()
    return render_template("lists.html", lists=user_lists)


@app.route("/lists/<int:list_id>", methods=["GET", "POST"])
@login_required
def list_tasks(list_id):
    current = owned_list(list_id)
    if not current:
        flash("List not found.", "error")
        return redirect(url_for("lists"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        if not title or len(title) > 160:
            flash("Task must be between 1 and 160 characters.", "error")
        else:
            with get_db() as db:
                db.execute("INSERT INTO tasks (user_id, list_id, title) VALUES (?, ?, ?)",
                           (session["user_id"], list_id, title))
            flash("Task added.", "success")
        return redirect(url_for("list_tasks", list_id=list_id))

    with get_db() as db:
        items = db.execute(
            "SELECT id, title, completed FROM tasks WHERE user_id = ? AND list_id = ? "
            "ORDER BY completed ASC, id DESC", (session["user_id"], list_id)
        ).fetchall()
    return render_template("tasks.html", current_list=current, tasks=items)


@app.post("/lists/<int:list_id>/rename")
@login_required
def rename_list(list_id):
    if not owned_list(list_id):
        flash("List not found.", "error")
        return redirect(url_for("lists"))
    name = request.form.get("name", "").strip()
    if not name or len(name) > 60:
        flash("List name must be between 1 and 60 characters.", "error")
    else:
        try:
            with get_db() as db:
                db.execute("UPDATE lists SET name = ? WHERE id = ? AND user_id = ?",
                           (name, list_id, session["user_id"]))
            flash("List renamed.", "success")
        except sqlite3.IntegrityError:
            flash("Another list already has that name.", "error")
    return redirect(url_for("lists"))


@app.post("/lists/<int:list_id>/delete")
@login_required
def delete_list(list_id):
    if not owned_list(list_id):
        flash("List not found.", "error")
    else:
        with get_db() as db:
            db.execute("DELETE FROM lists WHERE id = ? AND user_id = ?",
                       (list_id, session["user_id"]))
        flash("List and its tasks deleted.", "success")
    return redirect(url_for("lists"))


@app.post("/tasks/<int:task_id>/toggle")
@login_required
def toggle_task(task_id):
    with get_db() as db:
        task = db.execute(
            "SELECT id, completed, list_id FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, session["user_id"])
        ).fetchone()
        if not task:
            flash("Task not found.", "error")
            return redirect(url_for("lists"))
        db.execute("UPDATE tasks SET completed = ? WHERE id = ? AND user_id = ?",
                   (0 if task["completed"] else 1, task_id, session["user_id"]))
    return redirect(url_for("list_tasks", list_id=task["list_id"]))


@app.route("/tasks/<int:task_id>/edit", methods=["POST"])
@login_required
def edit_task(task_id):
    title = request.form.get("title", "").strip()
    with get_db() as db:
        task = db.execute(
            "SELECT list_id FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, session["user_id"])
        ).fetchone()
        if not task:
            flash("Task not found.", "error")
            return redirect(url_for("lists"))
        if not title or len(title) > 160:
            flash("Task must be between 1 and 160 characters.", "error")
        else:
            db.execute("UPDATE tasks SET title = ? WHERE id = ? AND user_id = ?",
                       (title, task_id, session["user_id"]))
            flash("Task updated.", "success")
    return redirect(url_for("list_tasks", list_id=task["list_id"]))


@app.post("/tasks/<int:task_id>/delete")
@login_required
def delete_task(task_id):
    with get_db() as db:
        task = db.execute(
            "SELECT list_id FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, session["user_id"])
        ).fetchone()
        if not task:
            flash("Task not found.", "error")
            return redirect(url_for("lists"))
        list_id = task["list_id"]
        db.execute("DELETE FROM tasks WHERE id = ? AND user_id = ?",
                   (task_id, session["user_id"]))
    return redirect(url_for("list_tasks", list_id=list_id))


@app.get("/health")
def health():
    return {"status": "ok"}, 200


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
