import csv
import io
import os
import time
from pathlib import Path
from threading import Lock

import requests

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# --------------------------------------------------
# FLASK CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "Please configure SECRET_KEY environment variable."
    )

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "false").lower() == "true"
)

SESSION_TIMEOUT = 30 * 60

BASE_DIR = Path(__file__).resolve().parent
USER_FILE = BASE_DIR / "users.txt"

DHAN_INSTRUMENT_URL = (
    "https://images.dhan.co/api-data/api-scrip-master.csv"
)

file_lock = Lock()
instrument_lock = Lock()

instrument_cache = {
    "data": None,
    "last_updated": 0
}


# --------------------------------------------------
# USER MANAGEMENT
# --------------------------------------------------

def find_user(username):

    if not USER_FILE.exists():
        return None

    with file_lock:
        with USER_FILE.open(
            "r",
            newline="",
            encoding="utf-8"
        ) as file:

            reader = csv.DictReader(
                file,
                fieldnames=[
                    "full_name",
                    "email",
                    "username",
                    "password_hash"
                ]
            )

            for user in reader:

                if user["username"].casefold() == username.casefold():
                    return user

    return None


def create_user(full_name, email, username, password):

    password_hash = generate_password_hash(password)

    with file_lock:

        USER_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        if USER_FILE.exists():

            with USER_FILE.open(
                "r",
                newline="",
                encoding="utf-8"
            ) as file:

                reader = csv.DictReader(
                    file,
                    fieldnames=[
                        "full_name",
                        "email",
                        "username",
                        "password_hash"
                    ]
                )

                for user in reader:

                    if user["username"].casefold() == username.casefold():
                        return False

        with USER_FILE.open(
            "a",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                full_name,
                email,
                username,
                password_hash
            ])

    return True


# --------------------------------------------------
# SESSION TIMEOUT MANAGEMENT
# --------------------------------------------------

@app.before_request
def check_session_timeout():

    login_time = session.get("login_time")

    if login_time is not None:

        elapsed = time.time() - login_time

        if elapsed >= SESSION_TIMEOUT:

            session.clear()

            if request.endpoint != "login":

                flash(
                    "Your session has expired. Please login again.",
                    "info"
                )

                return redirect(url_for("login"))


# --------------------------------------------------
# LOGIN PAGE
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def login():

    if session.get("username"):
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get("password", "")

        user = find_user(username)

        if user and check_password_hash(
            user["password_hash"],
            password
        ):

            session.clear()

            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["login_time"] = time.time()

            return redirect(url_for("home"))

        flash(
            "Invalid username or password.",
            "error"
        )

    return render_template("login.html")


# --------------------------------------------------
# CREATE USER PAGE
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form.get(
            "full_name", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip()

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get("password", "")

        if not all([
            full_name,
            email,
            username,
            password
        ]):

            flash("Please complete all fields.", "error")

        elif len(username) < 3:

            flash(
                "Username must contain at least 3 characters.",
                "error"
            )

        elif len(password) < 8:

            flash(
                "Password must contain at least 8 characters.",
                "error"
            )

        elif create_user(
            full_name,
            email,
            username,
            password
        ):

            flash(
                "Account created successfully. Please login.",
                "success"
            )

            return redirect(url_for("login"))

        else:

            flash(
                "Username already exists.",
                "error"
            )

    return render_template("register.html")


# --------------------------------------------------
# DHAN INSTRUMENT MASTER
# --------------------------------------------------

def get_dhan_instruments():

    # Cache for 6 hours

    if (
        instrument_cache["data"] is not None
        and time.time() - instrument_cache["last_updated"] < 21600
    ):

        return instrument_cache["data"]

    with instrument_lock:

        # Recheck after acquiring lock
        if (
            instrument_cache["data"] is not None
            and time.time() - instrument_cache["last_updated"] < 21600
        ):
            return instrument_cache["data"]

        response = requests.get(
            DHAN_INSTRUMENT_URL,
            timeout=60
        )

        response.raise_for_status()

        reader = csv.DictReader(
            io.StringIO(response.text)
        )

        instruments = []

        for raw_row in reader:

            # Dhan CSV headers can contain leading spaces.
            row = {
                key.strip(): (value or "").strip()
                for key, value in raw_row.items()
                if key
            }

            exchange = row.get(
                "SEM_EXM_EXCH_ID", ""
            ).upper()

            segment = row.get(
                "SEM_SEGMENT", ""
            ).upper()

            instrument_type = row.get(
                "SEM_INSTRUMENT_NAME", ""
            ).upper()

            symbol = row.get(
                "SEM_TRADING_SYMBOL", ""
            )

            display_name = (
                row.get("SEM_CUSTOM_SYMBOL", "")
                or row.get("SM_SYMBOL_NAME", "")
                or symbol
            )

            security_id = row.get(
                "SEM_SMST_SECURITY_ID", ""
            )

            if not security_id or not symbol:
                continue

            # NSE CASH EQUITY STOCKS
            if (
                exchange == "NSE"
                and segment == "E"
                and instrument_type == "EQUITY"
            ):

                instruments.append({

                    "name": display_name,
                    "symbol": symbol,
                    "security_id": security_id,
                    "exchange_segment": "NSE_EQ",
                    "category": "NSE Stocks"

                })

            # NSE INDICES
            elif (
                exchange in ("NSE", "IDX")
                and segment == "I"
            ):

                instruments.append({

                    "name": display_name,
                    "symbol": symbol,
                    "security_id": security_id,
                    "exchange_segment": "IDX_I",
                    "category": "NSE Indices"

                })

        instruments.sort(
            key=lambda item: (
                item["category"],
                item["symbol"]
            )
        )

        instrument_cache["data"] = instruments
        instrument_cache["last_updated"] = time.time()

        return instruments


# --------------------------------------------------
# INSTRUMENT API
# --------------------------------------------------

@app.route("/api/instruments")
def api_instruments():

    if not session.get("username"):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    try:

        instruments = get_dhan_instruments()

        return jsonify(instruments)

    except requests.RequestException:

        app.logger.exception(
            "Unable to download Dhan instrument master"
        )

        return jsonify({
            "error": "Unable to fetch Dhan instruments."
        }), 502

    except (KeyError, csv.Error):

        app.logger.exception(
            "Unable to parse Dhan instrument master"
        )

        return jsonify({
            "error": "Invalid instrument master format."
        }), 502


# --------------------------------------------------
# HOME DASHBOARD
# --------------------------------------------------


@app.route("/home")
def home():

    if not session.get("username"):
        return redirect(url_for("login"))

    # Restart session timeout whenever Home page is loaded/refreshed
    session["login_time"] = time.time()

    remaining = SESSION_TIMEOUT

    return render_template(
        "home.html",
        remaining=remaining
    )



# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.post("/logout")
def logout():

    session.clear()

    flash(
        "You have successfully logged out.",
        "info"
    )

    return redirect(url_for("login"))


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )