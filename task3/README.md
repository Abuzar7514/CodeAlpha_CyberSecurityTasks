# Task 3: Secure Coding Review

## Run the tests
```powershell
cd task3
py -m unittest -v
```

## Run static analysis
```powershell
py -m pip install -r requirements.txt
bandit -r .
```

See `SECURITY_REVIEW.md` for findings and remediation.
