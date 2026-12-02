# Class 12 Lab Report — Secrets, Permissions & Docker

**Course:** Computer Security (EPITA)  
**Target Application:** NotesApp  
**Closed Flaws:** `#12` (Secrets in Git History), `#6` (Loose Linux Permissions), `#13` (Insecure Container Configuration)

---

## 1. Executive Summary

The objective of this lab is to apply **secret rotation** and the **principle of least privilege** to limit the blast radius if an attacker bypasses application-level defenses:

1. **Change the Locks:** Secrets committed to Git history remain permanently accessible in repository snapshots. All exposed credentials were rotated, moved into an untracked local `.env` file, and enforced in PostgreSQL.
2. **Take Back the Keys:** The `web` container previously ran as `root`, exposed world-writable credential/backup files, and mounted both the host Docker socket and project directory. The container image and Compose configuration were hardened to run under a dedicated unprivileged `notesapp` user with minimal permissions and no host mounts.

---

## 2. Vulnerability Audit (Before Remediation)

### 2.1 Secrets in Git History & Working Tree (`#12`)

Inspecting commit `9f1e9fe` for the deleted file `web/config.py` revealed three hard-coded secrets still preserved in Git history:

| Secret Type | Variable / Key | Exposed Value in `9f1e9fe` |
| :--- | :--- | :--- |
| Database Password | `DB_PASSWORD` / `POSTGRES_PASSWORD` | `notesapp_pg_pw_2024` |
| JWT Signing Key | `JWT_SECRET` | `s3cr3t` |
| Flask Session Key | `SECRET_KEY` | `dev-session-key` |

Searching the current working tree (`git grep -n "notesapp_pg_pw_2024"`) confirmed that the legacy password was still active across **4 lines in 3 files**:
*