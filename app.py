import os
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
import bcrypt
import click
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for
)
from flask_wtf.csrf import CSRFProtect

import database
from validators import (
    validate_username,
    validate_email,
    validate_password,
    validate_feedback_subject,
    validate_feedback_message,
    validate_rating,
    validate_feedback_status
)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

# Use an environment variable for the secret key.
# The generated fallback is only for local development.
app.config["SECRET_KEY"] = os.environ.get(
    "SCFP_SECRET_KEY",
    secrets.token_hex(32)
)

# Session security settings
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Enable Secure cookies when deployed over HTTPS.
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SCFP_HTTPS", "false").lower() == "true"
)

app.config["PERMANENT_SESSION_LIFETIME"] = 1800

# Limit incoming request size to 1 MB.
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

# Enable CSRF protection for form submissions.
csrf = CSRFProtect(app)


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

database.init_db()


# --------------------------------------------------
# USER LOADING AND SESSION MANAGEMENT
# --------------------------------------------------

@app.before_request
def load_logged_in_user():
    """
    Load the authenticated user from the database
    for every incoming request.

    Only the user ID is stored in the session.
    The role is retrieved from the database.
    """

    user_id = session.get("user_id")

    if user_id is None:
        g.current_user = None
        return

    g.current_user = database.get_user_by_id(user_id)

    # Invalidate sessions belonging to deleted users.
    if g.current_user is None:
        session.clear()


# --------------------------------------------------
# AUTHENTICATION DECORATORS
# --------------------------------------------------

def login_required(view):
    """
    Require the user to be authenticated
    before accessing a protected route.
    """

    @wraps(view)
    def wrapped_view(*args, **kwargs):

        if g.current_user is None:
            flash("Please log in to access that page.", "warning")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped_view


def role_required(required_role):
    """
    Restrict a route to users with a specific role.

    The role is checked against the database-loaded user,
    not a client-controlled form field or cookie value.
    """

    def decorator(view):

        @wraps(view)
        def wrapped_view(*args, **kwargs):

            if g.current_user is None:
                flash("Please log in first.", "warning")
                return redirect(url_for("login"))

            if g.current_user["role"] != required_role:
                abort(403)

            return view(*args, **kwargs)

        return wrapped_view

    return decorator


# --------------------------------------------------
# HOME ROUTE
# --------------------------------------------------

@app.route("/")
def index():
    """
    Redirect visitors to the appropriate page.
    """

    if g.current_user is None:
        return redirect(url_for("login"))

    if g.current_user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))

    return redirect(url_for("customer_dashboard"))


# --------------------------------------------------
# CUSTOMER REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    """
    Register a new customer account.

    Public registration never accepts an admin role.
    """

    if g.current_user is not None:
        return redirect(url_for("index"))

    if request.method == "POST":

        try:
            username = validate_username(
                request.form.get("username", "")
            )

            email = validate_email(
                request.form.get("email", "")
            )

            password = validate_password(
                request.form.get("password", "")
            )

            confirm_password = request.form.get(
                "confirm_password", ""
            )

            if password != confirm_password:
                raise ValueError("Passwords do not match.")

            # Hash the password before storing it.
            password_hash = bcrypt.hashpw(
                password.encode("utf-8"),
                bcrypt.gensalt()
            ).decode("utf-8")

            # Public registration always creates customers.
            database.create_user(
                username=username,
                email=email,
                password_hash=password_hash,
                role="customer"
            )

            flash(
                "Account created successfully. You can now log in.",
                "success"
            )

            return redirect(url_for("login"))

        except ValueError as error:
            flash(str(error), "danger")

        except sqlite3.IntegrityError:
            flash(
                "That username or email address is already registered.",
                "danger"
            )

    return render_template("register.html")


# --------------------------------------------------
# USER LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Authenticate a user using email and password.

    Failed attempts are tracked in the database.
    """

    if g.current_user is not None:
        return redirect(url_for("index"))

    if request.method == "POST":

        email_input = request.form.get("email", "")
        password = request.form.get("password", "")

        try:
            email = validate_email(email_input)

            if not isinstance(password, str) or not password:
                raise ValueError("Enter your password.")

            user = database.get_user_by_email(email)

            if user is None:
                flash("Invalid email or password.", "danger")
                return render_template("login.html")

            # Check whether the account is locked.
            if user["locked_until"]:

                lockout_time = datetime.fromisoformat(
                    user["locked_until"]
                )

                if lockout_time > datetime.now(timezone.utc):
                    flash(
                        "Account temporarily locked. Please try again later.",
                        "danger"
                    )
                    return render_template("login.html")

                # Lockout has expired. Reset the counter.
                database.reset_failed_attempts(user["id"])

            # Verify the submitted password against the stored hash.
            password_matches = bcrypt.checkpw(
                password.encode("utf-8"),
                user["password_hash"].encode("utf-8")
            )

            if not password_matches:

                database.increment_failed_attempts(user["id"])

                # Check whether this attempt triggered a lockout.
                updated_user = database.get_user_by_email(email)

                if updated_user["locked_until"]:
                    flash(
                        "Too many failed attempts. Your account is "
                        "temporarily locked for five minutes.",
                        "danger"
                    )
                else:
                    flash("Invalid email or password.", "danger")

                return render_template("login.html")

            # Successful authentication.
            database.reset_failed_attempts(user["id"])

            # Clear old session data to prevent session fixation.
            session.clear()

            session["user_id"] = user["id"]
            session.permanent = True

            flash("Welcome back!", "success")

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("customer_dashboard"))

        except ValueError as error:
            flash(str(error), "danger")

    return render_template("login.html")


# --------------------------------------------------
# USER LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """
    Destroy the current session.
    """

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# --------------------------------------------------
# CUSTOMER DASHBOARD
# --------------------------------------------------

@app.route("/customer/dashboard")
@login_required
@role_required("customer")
def customer_dashboard():
    """
    Display feedback submitted by the logged-in customer.
    """

    feedback_entries = database.get_feedback_by_user(
        g.current_user["id"]
    )

    return render_template(
        "customer_dashboard.html",
        feedback_entries=feedback_entries
    )


# --------------------------------------------------
# SUBMIT CUSTOMER FEEDBACK
# --------------------------------------------------

@app.route("/feedback/submit", methods=["GET", "POST"])
@login_required
@role_required("customer")
def submit_feedback():
    """
    Validate and store a customer feedback submission.
    """

    if request.method == "POST":

        try:
            subject = validate_feedback_subject(
                request.form.get("subject", "")
            )

            message = validate_feedback_message(
                request.form.get("message", "")
            )

            rating = validate_rating(
                request.form.get("rating", "")
            )

            database.create_feedback(
                user_id=g.current_user["id"],
                subject=subject,
                message=message,
                rating=rating
            )

            flash("Your feedback was submitted successfully.", "success")

            return redirect(url_for("customer_dashboard"))

        except ValueError as error:
            flash(str(error), "danger")

    return render_template("submit_feedback.html")


# --------------------------------------------------
# ADMIN DASHBOARD
# --------------------------------------------------

@app.route("/admin/dashboard")
@login_required
@role_required("admin")
def admin_dashboard():
    """
    Display all customer feedback.

    Only administrators can access this route.
    """

    feedback_entries = database.get_all_feedback()

    return render_template(
        "admin_dashboard.html",
        feedback_entries=feedback_entries
    )


# --------------------------------------------------
# ADMIN FEEDBACK STATUS MANAGEMENT
# --------------------------------------------------

@app.route(
    "/admin/feedback/<int:feedback_id>/status",
    methods=["POST"]
)
@login_required
@role_required("admin")
def update_feedback(feedback_id):
    """
    Allow administrators to update feedback status.
    """

    try:
        status = validate_feedback_status(
            request.form.get("status", "")
        )

        rows_updated = database.update_feedback_status(
            feedback_id=feedback_id,
            status=status
        )

        if rows_updated == 0:
            abort(404)

        flash("Feedback status updated successfully.", "success")

    except ValueError as error:
        flash(str(error), "danger")

    return redirect(url_for("admin_dashboard"))


# --------------------------------------------------
# ADMIN ACCOUNT CREATION COMMAND
# --------------------------------------------------

@app.cli.command("create-admin")
def create_admin():
    """
    Create an administrator through the Flask CLI.

    This command is not exposed as a public web route.
    """

    click.echo("SCFP Administrator Account Setup")

    try:
        username = validate_username(
            click.prompt("Admin username")
        )

        email = validate_email(
            click.prompt("Admin email")
        )

        password = click.prompt(
            "Admin password",
            hide_input=True,
            confirmation_prompt=True
        )

        password = validate_password(password)

        password_hash = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        ).decode("utf-8")

        database.create_admin_user(
            username=username,
            email=email,
            password_hash=password_hash
        )

        click.echo("Administrator account created successfully.")

    except ValueError as error:
        raise click.ClickException(str(error))

    except sqlite3.IntegrityError:
        raise click.ClickException(
            "That username or email address is already registered."
        )


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(403)
def forbidden(error):
    """
    Display an access denied page.
    """

    return render_template("403.html"), 403


@app.errorhandler(404)
def not_found(error):
    """
    Display a page not found message.
    """

    return render_template("404.html"), 404


@app.errorhandler(413)
def request_too_large(error):
    """
    Reject requests exceeding the configured size limit.
    """

    return "Request is too large.", 413


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
