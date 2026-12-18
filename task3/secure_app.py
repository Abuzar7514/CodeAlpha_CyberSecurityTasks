import hmac
import sqlite3


def login(database_path: str, username: str, password: str) -> bool:
    if not isinstance(username, str) or not isinstance(password, str):
        return False
    if not username or not password:
        return False

    connection = sqlite3.connect(database_path)
    try:
        row = connection.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        connection.close()

    if row is None:
        return False
    return hmac.compare_digest(row[0], password)
