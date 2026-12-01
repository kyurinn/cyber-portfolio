# cyber-portfolio

Zero-dependency Python security, forensics, and systems utilities built using only the Python standard library (`re`, `json`, `hashlib`, `pathlib`, `collections`, `sys`) for portability and auditability on hardened Linux hosts.

---

## Implemented Tools

### 1. `python/01_ssh_log_parser.py` — SSH Brute-Force Log Analyzer
Parses Linux `auth.log` files to detect failed SSH login attempts across valid and invalid users, aggregates top offending IPs and targeted usernames, and exports a structured JSON incident report.

- **Regex extraction:** `timestamp`, `user`, `ip` from `sshd` failed password entries.
- **Console output:** Total failed attempts, Top 5 IPs, and Top 5 targeted users.
- **JSON export:** Writes structured incident data to `attacks.json`.

**Usage:**
```bash
python3 python/01_ssh_log_parser.py [path/to/auth.log]
# Defaults to ./data/sample_auth.log if no path is provided
```

---

### 2. `python/02_hash_integrity.py` — Streaming SHA-256 Integrity Verifier
Computes the cryptographic SHA-256 digest of a file in 64 KB chunks (`MAXCHUNK = 65536`) to keep memory usage constant on large artifacts, with optional hash verification for tamper detection.

- **Validation:** Verifies that an expected hash is a valid 64-character hexadecimal SHA-256 string.
- **Exit codes:** Returns `0` on `[OK] Match` (or digest print) and `1` on `[WARN] Not match`, missing file, or permission error.

**Usage:**
```bash
python3 python/02_hash_integrity.py <file> [expected_sha256]
```

---

## Structure

```text
cyber-portfolio/
└── python/
    ├── 01_ssh_log_parser.py
    ├── 02_hash_integrity.py
    ├── attacks.json
    └── data/
```
