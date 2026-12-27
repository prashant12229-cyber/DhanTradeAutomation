# Flask Login Website

## Features
- Login and create-user pages.
- User records are appended to `users.txt`, one CSV row per user.
- Passwords are stored as salted hashes, not readable plain text.
- Successful login opens the home page with a 30-minute fixed countdown.
- At zero, the browser submits the logout form automatically; the server also enforces expiry.

## Run on Windows PowerShell
```powershell
cd path\to\flask_login_website
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SECRET_KEY = "replace-this-with-a-long-random-secret"
python app.py
```
Open http://127.0.0.1:5000

`users.txt` is created automatically after the first successful registration. Do not commit
`users.txt` or your production secret key to Git. This simple file-backed example is suitable
for learning/local use; use a database, HTTPS, CSRF protection, and a production WSGI server
before exposing an authentication system to the internet.
