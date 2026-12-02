SECRETS + LEAST PRIVILEGE — NotesApp flaws #12, #6, #13 closed

Find:
  git show 9f1e9fe:web/config.py  -> DB password: notesapp_pg_pw_2024  (deleted on 9 Sept)
                                   (other secrets in 9f1e9fe: JWT secret = s3cr3t, session key = dev-session-key)
  git grep (today)                -> [ 4 ] lines in [ 3 ] files   (expect: 4 in 3)
  docker compose exec web id      -> [ uid=0(root) gid=0(root) groups=0(root) ]  (expect: uid=0(root))
  /app/config.env                 -> [ -rw-rw-rw- 1 root root ... /app/config.env ]  (expect: -rw-rw-rw-)
  (/app/backups/users_backup.sql, /var/run/docker.sock, /host also checked before fix)

Fix:
  3 new secrets in .env (not in Git), ${...} in docker-compose.yml, no default in app.py
  ALTER USER on the database
  Dockerfile: USER notesapp, log 0640, no config.env, no backup
  docker-compose.yml: no docker.sock, no /host

Closed:
  old DB password                 -> [ FATAL: password authentication failed for user "notesapp" ]  (expect: password authentication failed)
  id                              -> [ uid=...(notesapp) gid=...(notesapp) ... ]  (expect: uid=…(notesapp))
  config.env, backups, docker.sock, /host -> [ No such file or directory (4 times) ]  (expect: No such file, 4 times)

Still works:
  alice sees grades [x]  teacher saves a grade [x]  admin ping [x]