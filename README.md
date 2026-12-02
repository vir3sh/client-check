# Client Work Tracker

Ek link, ek database, sagalyanna same data. Node 22.13+ + SQLite (built-in, no native build needed). Uploads `DATA_DIR/uploads` madhe.

## Local / office PC var chalvayla
    npm install
    npm start          # http://localhost:3000
Pahilyanda start kelyavar 2 admin logins (maithili, owner) console madhe ani `data/INITIAL-PASSWORDS.txt` madhe disatat, prtyekacha vegla random password.
Admin names badalayche asel: pahilyanda `SEED_ADMINS="username:Name,username2:Name2" npm start`.

## Internet var ek link (Render / Railway / Fly / VPS)
1. Ha folder GitHub var push kara.
2. Render.com: New > Web Service > Docker. **Persistent Disk add kara, mount path `/data`** (tya shivay restart nantar data jato).
   Env: `DATA_DIR=/data`  (optional: `SEED_ADMINS`, `MAX_UPLOAD_MB`)
3. Pahilyanda logs madhe admin passwords disatil. Login karun Password button ne badla.
HTTPS automatic asto. Backup: `/data` folder (tracker.db + uploads) copy kara.

## Rules
- Management: sagle clients/tasks, delete, deadline badal, team add / password reset.
- Designer/editor: fakt aplech tasks, upload, feedback, time log. Delete / deadline badal nahi (server var enforce).
- Passwords bcrypt hashed, 6 chukiche attempt nantar 15 min lock.
