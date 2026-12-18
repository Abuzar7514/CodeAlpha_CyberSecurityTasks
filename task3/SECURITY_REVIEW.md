# Task 3: Secure Coding Review

## Scope
Application: small Python/SQLite login module
Language: Python
Methods: manual source review and focused unit testing

## Files
- `vulnerable_app.py` - intentionally insecure example
- `secure_app.py` - remediated implementation
- `test_secure_app.py` - verifies SQL injection resistance and basic input handling

## Findings

| ID | Severity | Finding | Evidence | Remediation |
|---|---|---|---|---|
| S-01 | Critical | SQL injection | `vulnerable_app.py` concatenates `username` and `password` into a SQL query | Use parameterized SQL with `?`; the fixed app does this |
| S-02 | Critical | Plaintext password storage example | The sample stores a literal password | Use Argon2 or bcrypt and verify with a constant-time password API |
| S-03 | High | Timing-unsafe credential comparison | Direct string/database comparisons can differ in execution time | Use `hmac.compare_digest` or an established password-verifier |
| S-04 | Medium | Missing input validation | Login values are not checked before use | Require non-empty strings and enforce length and format limits |
| S-05 | Low | Resource handling | The sample closes the connection manually | Use context managers and centralized database configuration |

## Review Summary
The vulnerable implementation permits SQL injection using input such as
`' OR 1=1 --`. The remediated implementation parameterizes lookup input and rejects
empty or non-string values. The secure example still uses a placeholder password
hash; production code should replace it with Argon2/bcrypt and a per-user random salt.

## Secure Coding Recommendations
1. Never construct SQL statements from untrusted text.
2. Store Argon2id or bcrypt password hashes with unique salts.
3. Apply MFA and rate-limit repeated failed logins.
4. Use centralized configuration for database paths and secrets.
5. Add authentication tests for injection, missing fields, wrong passwords, and duplicate users.
6. Run a static analyzer such as Bandit and a dependency scanner in CI.

## Validation
Run:

```powershell
cd task3
py -m unittest -v
```
