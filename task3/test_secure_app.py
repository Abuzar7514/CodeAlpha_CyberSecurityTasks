import sqlite3
import tempfile
import unittest

from secure_app import login


class SecureAppTests(unittest.TestCase):
    def setUp(self):
        fd, self.database_path = tempfile.mkstemp()
        import os
        os.close(fd)
        connection = sqlite3.connect(self.database_path)
        connection.execute(
            "CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT)"
        )
        connection.execute(
            "INSERT INTO users VALUES (?, ?)",
            ("alice", "stored-secret-hash"),
        )
        connection.commit()
        connection.close()

    def test_valid_login(self):
        self.assertTrue(login(self.database_path, "alice", "stored-secret-hash"))

    def test_injection_does_not_bypass_login(self):
        self.assertFalse(login(self.database_path, "' OR 1=1 --", "x"))

    def test_empty_credentials_fail(self):
        self.assertFalse(login(self.database_path, "", ""))

    def tearDown(self):
        import os
        os.unlink(self.database_path)


if __name__ == "__main__":
    unittest.main()
