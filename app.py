import os
import secrets
import sqlite3
from functools import wraps
from PIL import Image
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

from db import DB_PATH, get_connection, init_db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-in-production-utms")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
if os.environ.get("FLASK_ENV") == "production":
    app.config["SESSION_COOKIE_SECURE"] = True

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
init_db()


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


def verify_csrf():
    token = request.form.get("csrf_token", "")
    if not token or token != session.get("csrf_token"):
        abort(400, description="Invalid CSRF token.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if session.get("role") not in roles:
                flash("You do not have permission for this action.", "danger")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)

        return wrapped

    return decorator


def save_compressed_image(file_storage):
    if not file_storage or not file_storage.filename:
        return None
    if not allowed_file(file_storage.filename):
        raise ValueError("Only PNG, JPG, JPEG, and WEBP images are allowed.")

    ext = file_storage.filename.rsplit(".", 1)[1].lower()
    safe_name = f"{secrets.token_hex(8)}.jpg" if ext != "png" else f"{secrets.token_hex(8)}.png"
    save_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)

    img = Image.open(file_storage.stream)
    img.thumbnail((1024, 1024))
    if safe_name.endswith(".jpg"):
        img = img.convert("RGB")
        img.save(save_path, format="JPEG", quality=78, optimize=True)
    else:
        img.save(save_path, format="PNG", optimize=True)

    return f"uploads/{safe_name}"


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        verify_csrf()
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        conn = get_connection()
        user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["csrf_token"] = secrets.token_hex(16)
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    verify_csrf()
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    q = (request.args.get("q") or "").strip()
    status = (request.args.get("status") or "").strip()
    page = max(int(request.args.get("page", 1) or 1), 1)
    per_page = 6
    offset = (page - 1) * per_page

    where_clauses = []
    params = []

    if q:
        where_clauses.append("(tag_code LIKE ? OR species LIKE ? OR location LIKE ?)")
        like_q = f"%{q}%"
        params.extend([like_q, like_q, like_q])

    if status in {"Healthy", "Needs Care", "Critical"}:
        where_clauses.append("health_status = ?")
        params.append(status)

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

    conn = get_connection()
    total = conn.execute(f"SELECT COUNT(*) AS cnt FROM trees {where_sql}", params).fetchone()["cnt"]
    trees = conn.execute(
        f"""
        SELECT id, tag_code, species, location, planted_date, health_status, image_path
        FROM trees
        {where_sql}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
        """,
        params + [per_page, offset],
    ).fetchall()
    conn.close()

    total_pages = max((total + per_page - 1) // per_page, 1)

    return render_template(
        "dashboard.html",
        trees=trees,
        q=q,
        status=status,
        page=page,
        total_pages=total_pages,
        total=total,
    )


@app.route("/trees/new", methods=["GET", "POST"])
@login_required
@roles_required("admin", "staff")
def add_tree():
    if request.method == "POST":
        verify_csrf()
        tag_code = (request.form.get("tag_code") or "").strip().upper()
        species = (request.form.get("species") or "").strip()
        location = (request.form.get("location") or "").strip()
        planted_date = (request.form.get("planted_date") or "").strip()
        health_status = (request.form.get("health_status") or "").strip()
        notes = (request.form.get("notes") or "").strip()

        if not all([tag_code, species, location, planted_date]) or health_status not in {
            "Healthy",
            "Needs Care",
            "Critical",
        }:
            flash("Please fill all required fields with valid values.", "danger")
            return render_template("tree_form.html", mode="create", tree=None)

        try:
            image_path = save_compressed_image(request.files.get("image"))
        except ValueError as exc:
            flash(str(exc), "danger")
            return render_template("tree_form.html", mode="create", tree=None)

        try:
            conn = get_connection()
            conn.execute(
                """
                INSERT INTO trees (tag_code, species, location, planted_date, health_status, image_path, notes, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tag_code,
                    species,
                    location,
                    planted_date,
                    health_status,
                    image_path,
                    notes,
                    session["user_id"],
                ),
            )
            conn.commit()
            conn.close()
            flash("Tree record added successfully.", "success")
            return redirect(url_for("dashboard"))
        except sqlite3.IntegrityError:
            flash("Tag code already exists. Use a unique tag code.", "danger")

    return render_template("tree_form.html", mode="create", tree=None)


@app.route("/trees/<int:tree_id>")
@login_required
def tree_detail(tree_id):
    conn = get_connection()
    tree = conn.execute(
        """
        SELECT t.*, u.username AS creator_name
        FROM trees t
        LEFT JOIN users u ON t.created_by = u.id
        WHERE t.id = ?
        """,
        (tree_id,),
    ).fetchone()
    conn.close()

    if not tree:
        abort(404)
    return render_template("tree_detail.html", tree=tree)


@app.route("/trees/<int:tree_id>/edit", methods=["GET", "POST"])
@login_required
@roles_required("admin", "staff")
def edit_tree(tree_id):
    conn = get_connection()
    tree = conn.execute("SELECT * FROM trees WHERE id = ?", (tree_id,)).fetchone()
    if not tree:
        conn.close()
        abort(404)

    if request.method == "POST":
        verify_csrf()
        tag_code = (request.form.get("tag_code") or "").strip().upper()
        species = (request.form.get("species") or "").strip()
        location = (request.form.get("location") or "").strip()
        planted_date = (request.form.get("planted_date") or "").strip()
        health_status = (request.form.get("health_status") or "").strip()
        notes = (request.form.get("notes") or "").strip()

        if not all([tag_code, species, location, planted_date]) or health_status not in {
            "Healthy",
            "Needs Care",
            "Critical",
        }:
            conn.close()
            flash("Please provide valid required fields.", "danger")
            return render_template("tree_form.html", mode="edit", tree=tree)

        image_path = tree["image_path"]
        try:
            new_image = save_compressed_image(request.files.get("image"))
            if new_image:
                image_path = new_image
        except ValueError as exc:
            conn.close()
            flash(str(exc), "danger")
            return render_template("tree_form.html", mode="edit", tree=tree)

        try:
            conn.execute(
                """
                UPDATE trees
                SET tag_code = ?, species = ?, location = ?, planted_date = ?,
                    health_status = ?, image_path = ?, notes = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (tag_code, species, location, planted_date, health_status, image_path, notes, tree_id),
            )
            conn.commit()
            conn.close()
            flash("Tree record updated.", "success")
            return redirect(url_for("tree_detail", tree_id=tree_id))
        except sqlite3.IntegrityError:
            conn.close()
            flash("Tag code already belongs to another tree.", "danger")

    conn.close()
    return render_template("tree_form.html", mode="edit", tree=tree)


@app.route("/trees/<int:tree_id>/delete", methods=["POST"])
@login_required
@roles_required("admin")
def delete_tree(tree_id):
    verify_csrf()
    conn = get_connection()
    cur = conn.execute("DELETE FROM trees WHERE id = ?", (tree_id,))
    conn.commit()
    conn.close()

    if cur.rowcount == 0:
        abort(404)
    flash("Tree record deleted.", "info")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
