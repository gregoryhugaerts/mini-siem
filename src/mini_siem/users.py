"""Command-line tool for managing Mini SIEM user accounts.

    mini-siem-users create alice          # prompts for a password
    mini-siem-users list
    mini-siem-users passwd alice
    mini-siem-users disable alice / enable alice
    mini-siem-users delete alice

Passwords are prompted for without echoing. For scripts, --password-stdin
reads the password from the first line of standard input instead.
"""

import argparse
import getpass
import sys

from sqlmodel import Session, select

from mini_siem.auth import revoke_tokens
from mini_siem.models import User, create_database, engine
from mini_siem.security import hash_password

MIN_PASSWORD_LENGTH = 12


class UserError(Exception):
    """A problem to report to the person running the command."""


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != password:
            raise UserError("Passwords don't match.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise UserError(f"Use a password of at least {MIN_PASSWORD_LENGTH} characters.")
    return password


def _get(session: Session, username: str) -> User:
    user = session.exec(select(User).where(User.username == username)).first()
    if user is None:
        raise UserError(f"No user named {username!r}.")
    return user


def create(session: Session, username: str, password: str) -> User:
    if not username.strip():
        raise UserError("Username can't be empty.")
    if session.exec(select(User).where(User.username == username)).first():
        raise UserError(f"A user named {username!r} already exists.")
    user = User(username=username, password_hash=hash_password(password))
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def set_password(session: Session, username: str, password: str) -> None:
    user = _get(session, username)
    user.password_hash = hash_password(password)
    session.add(user)
    session.commit()
    revoke_tokens(session, user.id)  # log out existing sessions


def set_active(session: Session, username: str, active: bool) -> None:
    user = _get(session, username)
    user.is_active = active
    session.add(user)
    session.commit()
    if not active:
        revoke_tokens(session, user.id)


def delete(session: Session, username: str) -> None:
    user = _get(session, username)
    revoke_tokens(session, user.id)
    session.delete(user)
    session.commit()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mini-siem-users", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("create", "passwd"):
        cmd = commands.add_parser(name)
        cmd.add_argument("username")
        cmd.add_argument("--password-stdin", action="store_true")
    commands.add_parser("list")
    for name in ("disable", "enable", "delete"):
        commands.add_parser(name).add_argument("username")
    args = parser.parse_args(argv)

    engine.echo = False  # the engine logs every SQL statement by default
    create_database()
    try:
        with Session(engine) as session:
            if args.command == "create":
                user = create(session, args.username, _read_password(args.password_stdin))
                print(f"Created user {user.username!r}.")
            elif args.command == "passwd":
                set_password(session, args.username, _read_password(args.password_stdin))
                print(f"Changed the password for {args.username!r}.")
            elif args.command == "list":
                for user in session.exec(select(User).order_by(User.username)):
                    state = "" if user.is_active else "  (disabled)"
                    print(f"{user.username}{state}")
            elif args.command in ("disable", "enable"):
                set_active(session, args.username, args.command == "enable")
                print(f"{args.command.capitalize()}d {args.username!r}.")
            elif args.command == "delete":
                delete(session, args.username)
                print(f"Deleted {args.username!r}.")
    except UserError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
