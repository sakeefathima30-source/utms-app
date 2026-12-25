import os
import sqlite3
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "utms.db"))


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'staff', 'viewer')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS trees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tag_code TEXT NOT NULL UNIQUE,
            species TEXT NOT NULL,
            location TEXT NOT NULL,
            planted_date TEXT NOT NULL,
            health_status TEXT NOT NULL CHECK (health_status IN ('Healthy', 'Needs Care', 'Critical')),
            image_path TEXT,
            notes TEXT,
            created_by INTEGER,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
        )
    """)

    cur.execute("CREATE INDEX IF NOT EXISTS idx_trees_tag_code ON trees(tag_code)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_trees_species ON trees(species)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_trees_location ON trees(location)")

    # Default users (for initial testing; change passwords before final submission)
    default_users = [
        ("admin", "Admin@123", "admin"),
        ("staff", "Staff@123", "staff"),
        ("viewer", "Viewer@123", "viewer"),
    ]
    for username, raw_password, role in default_users:
        cur.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cur.fetchone() is None:
            cur.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(raw_password), role),
            )

    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("Database initialized at:", DB_PATH)
