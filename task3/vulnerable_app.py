import sqlite3


def login(username: str, password: str) -> bool:
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (username TEXT, password TEXT)")
    connection.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        ("alice", "password123"),
    )
    # VULNERABLE: password and username are placed in a SQL string.
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    result = connection.execute(query).fetchone()
    connection.close()
    return result is not None
