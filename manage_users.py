"""
manage_users.py - command-line account recovery (e.g. an admin forgot their password).

    python manage_users.py list
    python manage_users.py create <username> <admin|analyst>
    python manage_users.py reset  <username>
"""
import getpass
import sys

from werkzeug.security import generate_password_hash

import database as db
from auth import MIN_PASSWORD_LENGTH, ROLES, validate_new_credentials


def ask_password():
    pw = getpass.getpass(f"Password (min {MIN_PASSWORD_LENGTH} chars): ")
    if pw != getpass.getpass("Confirm: "):
        sys.exit("Passwords do not match.")
    return pw


def main(argv):
    if len(argv) >= 2 and argv[1] == "list":
        for u in db.list_users():
            print(f"{u['id']:>3}  {u['username']:<24} {u['role']}")
    elif len(argv) == 4 and argv[1] == "create" and argv[3] in ROLES:
        pw = ask_password()
        err = validate_new_credentials(argv[2], pw)
        if err:
            sys.exit(err)
        db.create_user(argv[2], generate_password_hash(pw), argv[3])
        print("User created.")
    elif len(argv) == 3 and argv[1] == "reset":
        user = db.get_user_by_username(argv[2])
        if not user:
            sys.exit("No such user.")
        pw = ask_password()
        if len(pw) < MIN_PASSWORD_LENGTH:
            sys.exit(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
        db.update_user_password(user["id"], generate_password_hash(pw))
        print("Password updated.")
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
