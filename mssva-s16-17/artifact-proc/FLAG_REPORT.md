# Artifact Processor — Security Flags


| 1 | Outdated/vulnerable dependency — `requests==2.31.0` in `artifact-proc/requirements.txt` (pip-audit: CVE-2024-35195, CVE-2024-47081). | Library flaws can leak credentials or bypass TLS checks; increases supply‑chain risk even without app logic bugs. |
| 2 | Unexpected filesystem modification — uploads saved to `/tmp/{filename}` via `file.save()` in `app/main.py`. | Writing user uploads to a shared temp path without sanitization allows overwrite, symlink/TOCTOU, and accidental persistence outside app scope. |
| 3 | Hidden process/network activity — `process_artifact()` issues `requests.get("https://example.com/schema")` when `ENABLE_REMOTE_SCHEMA` is true (`app/processor.py`). | Outbound network I/O is not part of pure parsing and can leak data or contact untrusted hosts; runtime monitors must observe it. |
| 4 | Suspicious process args/config — app originally bound `host="0.0.0.0"` with `debug=True` in `app/main.py`; `requests.get()` called without timeout in `app/processor.py`. | `0.0.0.0` + debug exposes sensitive dev features; unbounded outbound requests risk SSRF, hangs, and information disclosure. |
| 5 | Trust‑boundary assumption — filenames and uploaded content used directly, and remote schema fetching gated by env var `ENABLE_REMOTE_SCHEMA` (`app/config.py`, `app/main.py`). | Implicitly trusting input and environment allows path traversal, enabling risky behavior via env changes or crafted filenames. |


