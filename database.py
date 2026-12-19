
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


# Database file location
DATABASE_PATH = Path(__file__).resolve().parent / "scfp.db"

# Application-level constants
VALID_ROLES = {"customer", "admin"}
VALID_FEEDBACK_STATUSES = {"Pending", "Reviewed", "Resolved"}

MIN_RATING = 1
MAX_RATING = 5

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 5


def get_current_timestamp():
    """
    Return the current UTC timestamp in ISO 8601 format.
    """

    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_db_connection():
    """
    Open a SQLite connection.

    Automatically commits successful operations
    and rolls back transactions when an error occurs.
    """

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def init_db():
    """
    Create the database tables and indexes if they do not exist.
    """

    with get_db_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'customer'
                    CHECK (role IN ('customer', 'admin')),
                failed_attempts INTEGER NOT NULL DEFAULT 0
                    CHECK (failed_attempts >= 0),
                locked_until TEXT,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                subject TEXT NOT NULL,
                message TEXT NOT NULL,
                rating INTEGER NOT NULL
                    CHECK (rating BETWEEN 1 AND 5),
                status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK (status IN ('Pending', 'Reviewed', 'Resolved')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_feedback_user_id
            ON feedback(user_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_feedback_status
            ON feedback(status)
        """)


def create_user(username, email, password_hash, role="customer"):
    """
    Create a new user account.

    Public registration will use the default customer role.
    Admin creation is handled separately.
    """

    if role not in VALID_ROLES:
        raise ValueError("Invalid user role.")

    timestamp = get_current_timestamp()

    with get_db_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO users (
                username,
                email,
                password_hash,
                role,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            username,
            email,
            password_hash,
            role,
            timestamp
        ))

        return cursor.lastrowid


def create_admin_user(username, email, password_hash):
    """
    Create an administrator account through controlled setup.
    """

    return create_user(
        username=username,
        email=email,
        password_hash=password_hash,
        role="admin"
    )


def get_user_by_email(email):
    """
    Retrieve a user using their email address.
    """

    with get_db_connection() as connection:

        user = connection.execute("""
            SELECT *
            FROM users
            WHERE email = ?
        """, (email,)).fetchone()

        return user


def get_user_by_id(user_id):
    """
    Retrieve a user using their database ID.
    """

    with get_db_connection() as connection:

        user = connection.execute("""
            SELECT id, username, email, role, created_at
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        return user


def increment_failed_attempts(user_id):
    """
    Increase failed login attempts.

    Lock the account for five minutes after
    the fifth consecutive failed attempt.
    """

    with get_db_connection() as connection:

        user = connection.execute("""
            SELECT failed_attempts
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if user is None:
            return

        new_attempts = user["failed_attempts"] + 1

        if new_attempts >= MAX_LOGIN_ATTEMPTS:

            locked_until = (
                datetime.now(timezone.utc)
                + timedelta(minutes=LOCKOUT_MINUTES)
            ).isoformat()

            connection.execute("""
                UPDATE users
                SET failed_attempts = ?,
                    locked_until = ?
                WHERE id = ?
            """, (
                new_attempts,
                locked_until,
                user_id
            ))

        else:

            connection.execute("""
                UPDATE users
                SET failed_attempts = ?
                WHERE id = ?
            """, (
                new_attempts,
                user_id
            ))


def reset_failed_attempts(user_id):
    """
    Reset failed login attempts after successful authentication.
    """

    with get_db_connection() as connection:

        connection.execute("""
            UPDATE users
            SET failed_attempts = 0,
                locked_until = NULL
            WHERE id = ?
        """, (user_id,))


def create_feedback(user_id, subject, message, rating):
    """
    Store a new feedback submission.
    """

    timestamp = get_current_timestamp()

    with get_db_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO feedback (
                user_id,
                subject,
                message,
                rating,
                status,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, 'Pending', ?, ?)
        """, (
            user_id,
            subject,
            message,
            rating,
            timestamp,
            timestamp
        ))

        return cursor.lastrowid


def get_feedback_by_user(user_id):
    """
    Retrieve feedback submitted by a specific customer.
    """

    with get_db_connection() as connection:

        feedback = connection.execute("""
            SELECT *
            FROM feedback
            WHERE user_id = ?
            ORDER BY created_at DESC
        """, (user_id,)).fetchall()

        return feedback


def get_all_feedback():
    """
    Retrieve all feedback submissions for administrators.
    """

    with get_db_connection() as connection:

        feedback = connection.execute("""
            SELECT
                feedback.*,
                users.username,
                users.email
            FROM feedback
            JOIN users ON feedback.user_id = users.id
            ORDER BY feedback.created_at DESC
        """).fetchall()

        return feedback


def get_feedback_by_id_and_user(feedback_id, user_id):
    """
    Retrieve a feedback record only if it belongs to the user.
    """

    with get_db_connection() as connection:

        feedback = connection.execute("""
            SELECT *
            FROM feedback
            WHERE id = ? AND user_id = ?
        """, (
            feedback_id,
            user_id
        )).fetchone()

        return feedback


def update_feedback_status(feedback_id, status):
    """
    Update the status of a feedback submission.

    The status must be one of the predefined values.
    """

    if status not in VALID_FEEDBACK_STATUSES:
        raise ValueError("Invalid feedback status.")

    timestamp = get_current_timestamp()

    with get_db_connection() as connection:

        cursor = connection.execute("""
            UPDATE feedback
            SET status = ?,
                updated_at = ?
            WHERE id = ?
        """, (
            status,
            timestamp,
            feedback_id
        ))

        return cursor.rowcount
