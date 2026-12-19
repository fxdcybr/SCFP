
import re

# Allowed feedback statuses
VALID_FEEDBACK_STATUSES = {
    "Pending",
    "Reviewed",
    "Resolved"
}

# Input length limits
MIN_USERNAME_LENGTH = 3
MAX_USERNAME_LENGTH = 30

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 72  # bcrypt supports a maximum of 72 bytes

MIN_SUBJECT_LENGTH = 3
MAX_SUBJECT_LENGTH = 100

MIN_MESSAGE_LENGTH = 10
MAX_MESSAGE_LENGTH = 2000

MIN_RATING = 1
MAX_RATING = 5


def validate_username(username):
    """
    Validate and normalize a username.

    Allowed characters:
    - Letters
    - Numbers
    - Underscores
    """

    if not isinstance(username, str):
        raise ValueError("Username must be text.")

    username = username.strip()

    if not MIN_USERNAME_LENGTH <= len(username) <= MAX_USERNAME_LENGTH:
        raise ValueError(
            f"Username must be between {MIN_USERNAME_LENGTH} "
            f"and {MAX_USERNAME_LENGTH} characters."
        )

    if not re.fullmatch(r"[A-Za-z0-9_]+", username):
        raise ValueError(
            "Username can only contain letters, numbers, and underscores."
        )

    return username


def validate_email(email):
    """
    Validate and normalize an email address.
    """

    if not isinstance(email, str):
        raise ValueError("Email must be text.")

    email = email.strip().lower()

    if not email or len(email) > 254:
        raise ValueError("Enter a valid email address.")

    email_pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"

    if not re.fullmatch(email_pattern, email):
        raise ValueError("Enter a valid email address.")

    return email


def validate_password(password):
    """
    Validate password length using UTF-8 byte length.

    Passwords are not stripped because whitespace can
    legitimately be part of a password.

    bcrypt supports a maximum input length of 72 bytes.
    """

    if not isinstance(password, str):
        raise ValueError("Password must be text.")

    password_length = len(password.encode("utf-8"))

    if not MIN_PASSWORD_LENGTH <= password_length <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be between {MIN_PASSWORD_LENGTH} "
            f"and {MAX_PASSWORD_LENGTH} UTF-8 bytes."
        )

    if "\x00" in password:
        raise ValueError("Password contains an invalid character.")

    return password


def validate_feedback_subject(subject):
    """
    Validate and normalize a feedback subject.
    """

    if not isinstance(subject, str):
        raise ValueError("Subject must be text.")

    subject = subject.strip()

    if not MIN_SUBJECT_LENGTH <= len(subject) <= MAX_SUBJECT_LENGTH:
        raise ValueError(
            f"Subject must be between {MIN_SUBJECT_LENGTH} "
            f"and {MAX_SUBJECT_LENGTH} characters."
        )

    if any(ord(char) < 32 or ord(char) == 127 for char in subject):
        raise ValueError("Subject contains invalid characters.")

    return subject


def validate_feedback_message(message):
    """
    Validate and normalize a feedback message.

    Newlines and tabs are allowed.
    Other control characters are rejected.
    """

    if not isinstance(message, str):
        raise ValueError("Feedback message must be text.")

    message = message.strip()

    if not MIN_MESSAGE_LENGTH <= len(message) <= MAX_MESSAGE_LENGTH:
        raise ValueError(
            f"Feedback message must be between {MIN_MESSAGE_LENGTH} "
            f"and {MAX_MESSAGE_LENGTH} characters."
        )

    for char in message:
        if (ord(char) < 32 and char not in "\n\t") or ord(char) == 127:
            raise ValueError("Feedback message contains invalid characters.")

    return message


def validate_rating(rating):
    """
    Validate a feedback rating.

    Accepted values: integers from 1 to 5.
    """

    if isinstance(rating, bool):
        raise ValueError("Rating must be a whole number between 1 and 5.")

    if isinstance(rating, str):
        rating = rating.strip()

        if not rating.isdigit():
            raise ValueError("Rating must be a whole number between 1 and 5.")

        rating = int(rating)

    if not isinstance(rating, int):
        raise ValueError("Rating must be a whole number between 1 and 5.")

    if not MIN_RATING <= rating <= MAX_RATING:
        raise ValueError(
            f"Rating must be between {MIN_RATING} and {MAX_RATING}."
        )

    return rating


def validate_feedback_status(status):
    """
    Validate a feedback status.

    Only predefined statuses are accepted.
    """

    if not isinstance(status, str):
        raise ValueError("Invalid feedback status.")

    if status not in VALID_FEEDBACK_STATUSES:
        raise ValueError("Invalid feedback status.")

    return status
