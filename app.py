
import csv
import io
import os
import time
import logging

from datetime import datetime, timedelta
from pathlib import Path
from threading import Lock
from zoneinfo import ZoneInfo

import requests
from dotenv import load_dotenv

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

from flask_socketio import SocketIO, emit

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from dhanhq import DhanContext, dhanhq, MarketFeed


# ==================================================
# ENVIRONMENT CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")


# ==================================================
# FLASK CONFIGURATION
# ==================================================

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "Please configure SECRET_KEY in your .env file."
    )

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "false").lower() == "true"
)

SESSION_TIMEOUT = 30 * 60

socketio = SocketIO(
    app,
    async_mode="threading",
    cors_allowed_origins=[]
)

logging.basicConfig(level=logging.INFO)

app.logger.setLevel(logging.INFO)


# ==================================================
# FILE CONFIGURATION
# ==================================================

USER_FILE = BASE_DIR / "users.txt"

DHAN_INSTRUMENT_URL = (
    "https://images.dhan.co/api-data/api-scrip-master.csv"
)

file_lock = Lock()
instrument_lock = Lock()
feed_lock = Lock()


# ==================================================
# DHAN API CONFIGURATION
# ==================================================

DHAN_CLIENT_ID = os.environ.get("DHAN_CLIENT_ID", "").strip()

DHAN_ACCESS_TOKEN = os.environ.get(
    "DHAN_ACCESS_TOKEN", ""
).strip()

dhan_context = None
dhan_client = None

if DHAN_CLIENT_ID and DHAN_ACCESS_TOKEN:

    try:

        dhan_context = DhanContext(
            DHAN_CLIENT_ID,
            DHAN_ACCESS_TOKEN
        )

        dhan_client = dhanhq(dhan_context)

        app.logger.info("Dhan API client initialized.")

    except Exception:

        app.logger.exception(
            "Unable to initialize Dhan API client."
        )

else:

    app.logger.warning(
        "Dhan credentials are missing from .env."
    )


# ==================================================
# INSTRUMENT CACHE
# ==================================================

instrument_cache = {
    "data": None,
    "last_updated": 0
}

INSTRUMENT_CACHE_SECONDS = 21600


# ==================================================
# LIVE MARKET FEED GLOBALS
# ==================================================

market_feed = None
active_feed_key = None


# ==================================================
# OPTION CHAIN MONITOR GLOBALS
# ==================================================

OPTION_CHAIN_REFRESH_SECONDS = 15
OPTION_CHAIN_STRIKES_EACH_SIDE = 16
OPTION_CHAIN_LOG_LOCK = Lock()

option_chain_worker_lock = Lock()
option_chain_worker_generation = 0
option_chain_worker_key = None



# ==================================================
# USER MANAGEMENT
# ==================================================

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


# ==================================================
# SESSION TIMEOUT
# ==================================================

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


# ==================================================
# LOGIN
# ==================================================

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


# ==================================================
# REGISTRATION
# ==================================================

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

            flash(
                "Please complete all fields.",
                "error"
            )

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


# ==================================================
# INSTRUMENT NAME VALIDATION
# ==================================================

def is_valid_instrument_name(value):

    value = str(value or "").strip()

    if not value:
        return False

    # Reject numeric-only values such as "51".
    if value.isdigit():
        return False

    return True


def get_instrument_display_name(row):

    trading_symbol = row.get(
        "SEM_TRADING_SYMBOL", ""
    ).strip()

    custom_symbol = row.get(
        "SEM_CUSTOM_SYMBOL", ""
    ).strip()

    alternate_name = row.get(
        "SM_SYMBOL_NAME", ""
    ).strip()

    # Prefer the actual trading symbol.
    if is_valid_instrument_name(trading_symbol):
        return trading_symbol

    # Use custom symbol only if it is not numeric.
    if is_valid_instrument_name(custom_symbol):
        return custom_symbol

    # Last available alternative.
    if is_valid_instrument_name(alternate_name):
        return alternate_name

    return trading_symbol or custom_symbol or alternate_name


# ==================================================
# DHAN INSTRUMENT MASTER
# ==================================================

def get_dhan_instruments():

    current_time = time.time()

    if (
        instrument_cache["data"] is not None
        and current_time - instrument_cache["last_updated"]
        < INSTRUMENT_CACHE_SECONDS
    ):

        return instrument_cache["data"]

    with instrument_lock:

        current_time = time.time()

        if (
            instrument_cache["data"] is not None
            and current_time - instrument_cache["last_updated"]
            < INSTRUMENT_CACHE_SECONDS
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
        seen_instruments = set()

        for raw_row in reader:

            row = {
                str(key).strip().lstrip("\ufeff"): (
                    value or ""
                ).strip()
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
            ).strip()

            security_id = row.get(
                "SEM_SMST_SECURITY_ID", ""
            ).strip()

            if not security_id or not symbol:
                continue

            # Corrected instrument display-name extraction.
            display_name = get_instrument_display_name(row)

            item = None

            # --------------------------------------
            # NSE EQUITY
            # --------------------------------------

            if (
                exchange == "NSE"
                and segment == "E"
                and instrument_type == "EQUITY"
            ):

                item = {
                    "name": display_name,
                    "symbol": symbol,
                    "security_id": security_id,
                    "exchange": "NSE",
                    "exchange_segment": "NSE_EQ",
                    "category": "NSE Stocks",
                    "instrument_type": "EQUITY"
                }

            # --------------------------------------
            # BSE EQUITY
            # --------------------------------------

            elif (
                exchange == "BSE"
                and segment == "E"
                and instrument_type == "EQUITY"
            ):

                item = {
                    "name": display_name,
                    "symbol": symbol,
                    "security_id": security_id,
                    "exchange": "BSE",
                    "exchange_segment": "BSE_EQ",
                    "category": "BSE Stocks",
                    "instrument_type": "EQUITY"
                }

            # --------------------------------------
            # NSE / BSE INDICES
            # --------------------------------------

            elif (
                exchange in ("NSE", "BSE", "IDX")
                and segment == "I"
            ):

                index_category = (
                    "BSE Indices"
                    if exchange == "BSE"
                    else "NSE Indices"
                )

                item = {
                    "name": display_name,
                    "symbol": symbol,
                    "security_id": security_id,
                    "exchange": exchange,
                    "exchange_segment": "IDX_I",
                    "category": index_category,
                    "instrument_type": "INDEX"
                }

            if item is None:
                continue

            unique_key = (
                item["exchange_segment"],
                item["security_id"]
            )

            if unique_key in seen_instruments:
                continue

            seen_instruments.add(unique_key)

            instruments.append(item)

        instruments.sort(
            key=lambda item: (
                item["category"],
                item["symbol"]
            )
        )

        instrument_cache["data"] = instruments
        instrument_cache["last_updated"] = time.time()

        app.logger.info(
            "Loaded %s Dhan instruments.",
            len(instruments)
        )

        return instruments


# ==================================================
# FIND VALID INSTRUMENT
# ==================================================

def find_instrument(security_id, exchange_segment):

    instruments = get_dhan_instruments()

    for item in instruments:

        if (
            str(item["security_id"]) == str(security_id)
            and item["exchange_segment"] == exchange_segment
        ):

            return item

    return None


# ==================================================
# INSTRUMENT API
# ==================================================

@app.route("/api/instruments")
def api_instruments():

    if not session.get("username"):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    try:

        return jsonify(get_dhan_instruments())

    except requests.RequestException:

        app.logger.exception(
            "Unable to download Dhan instrument master."
        )

        return jsonify({
            "error": "Unable to fetch Dhan instruments."
        }), 502

    except Exception:

        app.logger.exception(
            "Unable to process Dhan instrument master."
        )

        return jsonify({
            "error": "Unable to process instrument master."
        }), 502


# ==================================================
# HISTORICAL CANDLE DATA
# ==================================================

@app.route("/api/chart/history")
def chart_history():

    if not session.get("username"):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    if dhan_client is None:

        return jsonify({
            "error": "Dhan API credentials are not configured."
        }), 503

    security_id = request.args.get(
        "security_id", ""
    ).strip()

    exchange_segment = request.args.get(
        "exchange_segment", ""
    ).strip()

    try:

        interval = int(
            request.args.get("interval", "5")
        )

    except ValueError:

        return jsonify({
            "error": "Invalid chart interval."
        }), 400

    if interval not in (1, 5, 15, 25, 60):

        return jsonify({
            "error": "Supported intervals are 1, 5, 15, 25 and 60 minutes."
        }), 400

    if exchange_segment not in (
        "NSE_EQ",
        "BSE_EQ",
        "IDX_I"
    ):

        return jsonify({
            "error": "Unsupported exchange segment."
        }), 400

    if not security_id:

        return jsonify({
            "error": "Security ID is required."
        }), 400

    try:

        instrument = find_instrument(
            security_id,
            exchange_segment
        )

        if instrument is None:

            return jsonify({
                "error": "Instrument not found in Dhan instrument master."
            }), 404

        to_date = datetime.now().date()

        from_date = to_date - timedelta(days=5)

        response = dhan_client.intraday_minute_data(
            security_id=security_id,
            exchange_segment=exchange_segment,
            instrument_type=instrument["instrument_type"],
            from_date=from_date.strftime("%Y-%m-%d"),
            to_date=to_date.strftime("%Y-%m-%d"),
            interval=interval,
            oi=False
        )

        if not isinstance(response, dict):

            return jsonify({
                "error": "Unexpected response from Dhan historical API."
            }), 502

        if str(response.get("status", "")).lower() not in (
            "success",
            "ok"
        ):

            app.logger.error(
                "Dhan historical API response: %s",
                response
            )

            return jsonify({
                "error": (
                    response.get("remarks")
                    or response.get("message")
                    or "Dhan historical data request failed."
                )
            }), 502

        data = response.get("data") or {}

        timestamps = (
            data.get("timestamp")
            or data.get("time")
            or []
        )

        opens = data.get("open") or []
        highs = data.get("high") or []
        lows = data.get("low") or []
        closes = data.get("close") or []
        volumes = data.get("volume") or []

        candles = []

        total = min(
            len(timestamps),
            len(opens),
            len(highs),
            len(lows),
            len(closes)
        )

        for index in range(total):

            try:

                timestamp = timestamps[index]

                if isinstance(timestamp, str):

                    if timestamp.isdigit():

                        timestamp = int(timestamp)

                    else:

                        parsed = datetime.fromisoformat(
                            timestamp.replace("Z", "+00:00")
                        )

                        timestamp = int(parsed.timestamp())

                timestamp = int(timestamp)

                if timestamp > 1000000000000:
                    timestamp = timestamp // 1000

                candle = {
                    "time": timestamp,
                    "open": float(opens[index]),
                    "high": float(highs[index]),
                    "low": float(lows[index]),
                    "close": float(closes[index])
                }

                if index < len(volumes):

                    candle["volume"] = float(
                        volumes[index] or 0
                    )

                candles.append(candle)

            except (ValueError, TypeError, OverflowError):

                continue

        candles.sort(
            key=lambda candle: candle["time"]
        )

        return jsonify({
            "candles": candles,
            "interval": interval,
            "security_id": security_id,
            "exchange_segment": exchange_segment
        })

    except Exception:

        app.logger.exception(
            "Historical chart data request failed."
        )

        return jsonify({
            "error": "Unable to load historical chart data from Dhan."
        }), 502



# ==================================================
# OPTION CHAIN FETCH + 15 SECOND LOGGER
# ==================================================

def get_option_chain_underlying_segment(instrument):
    """
    Return the underlying segment used by Dhan Option Chain APIs.
    Dhan expects IDX_I for indices and NSE_EQ / BSE_EQ for equity underlyings.
    These are intentionally NOT converted to NSE_FNO / BSE_FNO.
    """
    segment = str(
        instrument.get("exchange_segment", "")
    ).strip().upper()

    if segment in ("IDX_I", "NSE_EQ", "BSE_EQ"):
        return segment

    raise RuntimeError(
        f"Unsupported Dhan option-chain underlying segment: {segment!r}"
    )


def get_nearest_option_expiry(instrument):
    """
    Get the nearest active expiry date for the selected underlying.
    Pass the actual underlying segment required by Dhan: IDX_I for indices,
    NSE_EQ for NSE equity underlyings, and BSE_EQ for BSE equity underlyings.
    """
    if dhan_client is None:
        raise RuntimeError("Dhan API client is not initialized.")

    option_exchange_segment = get_option_chain_underlying_segment(instrument)
    security_id = int(instrument["security_id"])

    app.logger.info(
        "Requesting Dhan expiry list: security_id=%s, under_exchange_segment=%s",
        security_id,
        option_exchange_segment
    )

    response = dhan_client.expiry_list(
        under_security_id=security_id,
        under_exchange_segment=option_exchange_segment
    )

    app.logger.info(
        "Dhan expiry_list raw response type=%s keys=%s",
        type(response).__name__,
        list(response.keys()) if isinstance(response, dict) else "N/A"
    )

    if not isinstance(response, dict):
        raise RuntimeError(
            f"Unexpected response from Dhan expiry-list API: {type(response).__name__}"
        )

    status = str(response.get("status", "")).lower()
    if status not in ("success", "ok", ""):
        app.logger.warning(
            "Dhan expiry_list non-success status=%s remarks=%s",
            status,
            response.get("remarks") or response.get("message")
        )

    # Extract expiry dates from various possible response shapes.
    # Dhan SDK returns: {"status":"success","data":{"data":["2027-01-05",...],"status":"success"}}
    expiry_dates = response.get("data") or response.get("expiry") or response.get("expiry_dates") or []

    if isinstance(expiry_dates, dict):
        expiry_dates = (
            expiry_dates.get("data")
            or expiry_dates.get("expiry")
            or expiry_dates.get("expiry_dates")
            or list(expiry_dates.values())
            or []
        )

    # One more level of nesting safety
    if isinstance(expiry_dates, dict):
        expiry_dates = expiry_dates.get("data") or list(expiry_dates.values()) or []

    if not isinstance(expiry_dates, (list, tuple)):
        app.logger.error(
            "Unexpected expiry-list data format. type=%s value=%r",
            type(expiry_dates).__name__,
            expiry_dates
        )
        raise RuntimeError(
            f"Unexpected expiry-list data format from Dhan: {type(expiry_dates).__name__}"
        )

    today = datetime.now(ZoneInfo("Asia/Kolkata")).date()
    valid_expiries = []

    for expiry_value in expiry_dates:
        try:
            expiry_text = str(expiry_value).strip()
            if not expiry_text:
                continue

            expiry_date = None

            # Try common date formats
            for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d"):
                try:
                    expiry_date = datetime.strptime(expiry_text[:10], fmt[:10] if len(fmt) > 10 else fmt).date()
                    break
                except ValueError:
                    continue

            # Also try full ISO parse
            if expiry_date is None:
                try:
                    expiry_date = datetime.fromisoformat(expiry_text.replace("Z", "+00:00")).date()
                except ValueError:
                    pass

            if expiry_date is not None and expiry_date >= today:
                valid_expiries.append((
                    expiry_date,
                    expiry_date.strftime("%Y-%m-%d")
                ))

        except (TypeError, ValueError, AttributeError):
            continue

    if not valid_expiries:
        app.logger.error(
            "Dhan returned no usable future expiries. "
            "Instrument=%s, underlying segment=%s, raw data=%r",
            instrument.get("name") or instrument.get("symbol"),
            option_exchange_segment,
            expiry_dates[:5] if expiry_dates else None
        )
        raise RuntimeError(
            "No active/future option expiry found for this instrument."
        )

    valid_expiries.sort(key=lambda item: item[0])
    nearest = valid_expiries[0][1]

    app.logger.info(
        "Nearest expiry resolved: %s (from %d candidates)",
        nearest,
        len(valid_expiries)
    )
    return nearest


def _option_number(option_data, field, default=0.0):
    """Safely convert a raw Dhan option-chain field to float."""
    if not isinstance(option_data, dict):
        return default

    try:
        value = option_data.get(field, default)
        return float(value if value is not None else default)
    except (TypeError, ValueError):
        return default


def _format_option_value(value, decimals=2):
    try:
        return f"{float(value):,.{decimals}f}"
    except (TypeError, ValueError):
        return "-"


def fetch_and_log_option_chain(instrument, expiry):
    """
    Fetch the complete Dhan option chain, then log only ATM-16 to ATM+16.
    Spot and strike selection are derived from the same Dhan response.
    """
    if dhan_client is None:
        raise RuntimeError("Dhan API client is not initialized.")

    option_exchange_segment = get_option_chain_underlying_segment(instrument)

    response = dhan_client.option_chain(
        under_security_id=int(instrument["security_id"]),
        under_exchange_segment=option_exchange_segment,
        expiry=expiry
    )

    if not isinstance(response, dict):
        raise RuntimeError("Unexpected response from Dhan option-chain API.")

    if str(response.get("status", "")).lower() not in ("success", "ok"):
        raise RuntimeError(
            response.get("remarks")
            or response.get("message")
            or "Dhan option-chain request failed."
        )

    # Dhan responses may be wrapped as either data.oc or data.data.oc.
    # Unwrap the inner data object when the outer object does not contain "oc".
    data = response.get("data") or {}
    if not isinstance(data, dict):
        raise RuntimeError("Dhan option-chain response has invalid data.")

    if not isinstance(data.get("oc"), dict) and isinstance(data.get("data"), dict):
        data = data["data"]

    spot = _option_number(data, "last_price", default=None)
    if spot is None or spot <= 0:
        # Keep alternate names as defensive compatibility for response variants.
        spot = _option_number(data, "spot", default=None)

    option_chain = data.get("oc") or {}
    if not isinstance(option_chain, dict) or not option_chain:
        app.logger.error(
            "Dhan option-chain response contains no strikes. "
            "Instrument=%s, security_id=%s, segment=%s, expiry=%s, "
            "response_keys=%s, data_keys=%s, raw_response=%r",
            instrument.get("name") or instrument.get("symbol"),
            instrument.get("security_id"),
            option_exchange_segment,
            expiry,
            list(response.keys()),
            list(data.keys()),
            response
        )
        raise RuntimeError("Dhan returned an empty option chain.")

    strikes = []
    for strike_text in option_chain.keys():
        try:
            strikes.append(float(strike_text))
        except (TypeError, ValueError):
            continue

    strikes = sorted(set(strikes))

    if not strikes:
        raise RuntimeError("No valid strike prices found in Dhan option chain.")

    # The Dhan option-chain response's last_price is the underlying spot.
    if spot is None or spot <= 0:
        raise RuntimeError(
            "Underlying spot price is missing from Dhan option-chain response."
        )

    atm_index = min(
        range(len(strikes)),
        key=lambda index: abs(strikes[index] - spot)
    )

    first_index = max(0, atm_index - OPTION_CHAIN_STRIKES_EACH_SIDE)
    last_index = min(
        len(strikes),
        atm_index + OPTION_CHAIN_STRIKES_EACH_SIDE + 1
    )
    selected_strikes = strikes[first_index:last_index]

    # Per-strike PCR = PE OI / CE OI. Also calculate total PCR for the
    # displayed 33-strike window and print it in the log header.
    total_ce_oi = 0.0
    total_pe_oi = 0.0
    rows = []

    for strike in selected_strikes:
        strike_key = next(
            key for key in option_chain.keys()
            if _safe_float(key) == strike
        )
        strike_data = option_chain.get(strike_key) or {}
        ce = strike_data.get("ce") or {}
        pe = strike_data.get("pe") or {}

        ce_oi = _option_number(ce, "oi")
        pe_oi = _option_number(pe, "oi")

        # Dhan's Option Chain response provides previous_oi. Calculate
        # OI change locally so the table does not depend on a non-standard
        # oi_change response field.
        ce_previous_oi = _option_number(ce, "previous_oi", default=0.0)
        pe_previous_oi = _option_number(pe, "previous_oi", default=0.0)
        ce_oi_change = ce_oi - ce_previous_oi
        pe_oi_change = pe_oi - pe_previous_oi

        ce_change_pct = (
            (ce_oi_change / ce_previous_oi) * 100
            if ce_previous_oi > 0 else 0.0
        )
        pe_change_pct = (
            (pe_oi_change / pe_previous_oi) * 100
            if pe_previous_oi > 0 else 0.0
        )

        total_ce_oi += ce_oi
        total_pe_oi += pe_oi

        rows.append({
            "strike": strike,
            "pcr": (pe_oi / ce_oi) if ce_oi > 0 else 0.0,
            # CE fields
            "ce_volume": _option_number(ce, "volume"),
            "ce_oi": ce_oi,
            "ce_oi_change": ce_oi_change,
            "ce_change_pct": ce_change_pct,
            "ce_oi_lakh": ce_oi / 100000,
            "ce_ltp": _option_number(ce, "last_price"),
            "ce_iv": _option_number(ce, "implied_volatility"),
            "ce_delta": _option_number(ce, "delta"),
            "ce_gamma": _option_number(ce, "gamma"),
            "ce_theta": _option_number(ce, "theta"),
            "ce_vega": _option_number(ce, "vega"),
            # PE fields
            "pe_volume": _option_number(pe, "volume"),
            "pe_oi": pe_oi,
            "pe_oi_change": pe_oi_change,
            "pe_change_pct": pe_change_pct,
            "pe_oi_lakh": pe_oi / 100000,
            "pe_ltp": _option_number(pe, "last_price"),
            "pe_iv": _option_number(pe, "implied_volatility"),
            "pe_delta": _option_number(pe, "delta"),
            "pe_gamma": _option_number(pe, "gamma"),
            "pe_theta": _option_number(pe, "theta"),
            "pe_vega": _option_number(pe, "vega"),
        })

    overall_pcr = (
        total_pe_oi / total_ce_oi if total_ce_oi > 0 else 0.0
    )

    # Fixed-width CALLS | STRIKE | PUTS terminal table with all columns.
    header = (
        f"{'CE GAMMA':>9} {'CE VEGA':>8} {'CE THETA':>9} {'CE DELTA':>9} "
        f"{'PCR':>7} {'CE VOL':>10} {'CE OI CHG':>11} {'CE CHG%':>8} "
        f"{'CE OI(L)':>9} {'CE LTP':>9} {'CE IV':>7} | "
        f"{'STRIKE':>10} | "
        f"{'PE IV':>7} {'PE LTP':>9} {'PE OI(L)':>9} {'PE CHG%':>8} "
        f"{'PE OI CHG':>11} {'PE VOL':>10} {'PE DELTA':>9} {'PE THETA':>9} "
        f"{'PE VEGA':>8} {'PE GAMMA':>9}"
    )
    separator = "-" * len(header)

    table_lines = [header, separator]

    for row in rows:
        table_lines.append(
            f"{row['ce_gamma']:>9.4f} "
            f"{row['ce_vega']:>8.2f} "
            f"{row['ce_theta']:>9.2f} "
            f"{row['ce_delta']:>9.2f} "
            f"{row['pcr']:>7.2f} "
            f"{row['ce_volume']:>10,.0f} "
            f"{row['ce_oi_change']:>11,.0f} "
            f"{row['ce_change_pct']:>7.1f}% "
            f"{row['ce_oi_lakh']:>9.2f} "
            f"{row['ce_ltp']:>9.2f} "
            f"{row['ce_iv']:>7.2f} | "
            f"{row['strike']:>10,.2f} | "
            f"{row['pe_iv']:>7.2f} "
            f"{row['pe_ltp']:>9.2f} "
            f"{row['pe_oi_lakh']:>9.2f} "
            f"{row['pe_change_pct']:>7.1f}% "
            f"{row['pe_oi_change']:>11,.0f} "
            f"{row['pe_volume']:>10,.0f} "
            f"{row['pe_delta']:>9.2f} "
            f"{row['pe_theta']:>9.2f} "
            f"{row['pe_vega']:>8.2f} "
            f"{row['pe_gamma']:>9.4f}"
        )

    table_lines.append(separator)

    now_ist = datetime.now(ZoneInfo("Asia/Kolkata")).strftime(
        "%Y-%m-%d %H:%M:%S IST"
    )

    log_text = (
        "\n"
        + "=" * len(header)
        + f"\nOPTION CHAIN | {instrument.get('name') or instrument.get('symbol')}"
        + f"\nSecurity ID: {instrument['security_id']}"
        + f" | Segment: {instrument['exchange_segment']}"
        + f" | Expiry: {expiry}"
        + f"\nSpot: {spot:,.2f} | ATM: {strikes[atm_index]:,.2f}"
        + f" | Range: {len(rows)} strikes "
        + f"({OPTION_CHAIN_STRIKES_EACH_SIDE} below + ATM + "
        f"{OPTION_CHAIN_STRIKES_EACH_SIDE} above, where available)"
        + f"\nOverall PCR (displayed range): {overall_pcr:.2f}"
        + f" | Refreshed: {now_ist}"
        + "\n"
        + "\n".join(table_lines)
        + "\n"
        + "=" * len(header)
    )

    with OPTION_CHAIN_LOG_LOCK:
        app.logger.info("%s", log_text)

    return {
        "spot": spot,
        "atm_strike": strikes[atm_index],
        "expiry": expiry,
        "rows": rows,
        "overall_pcr": overall_pcr,
    }


def _safe_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# ==================================================
# OPTION CHAIN LEVELS (SUPPORT / RESISTANCE)
# ==================================================

OPTION_CHAIN_LEVELS = {}
OPTION_CHAIN_LEVELS_LOCK = Lock()


def _matching_maximum_strike(candidates, oi_key, volume_key):
    """Find a strike that has both the maximum OI and maximum Volume.

    A level is confirmed only when at least one strike is in both the
    max-OI set and the max-Volume set.
    """
    valid = []
    for row in candidates:
        strike = _safe_float(row.get("strike"))
        oi_value = _safe_float(row.get(oi_key))
        volume_value = _safe_float(row.get(volume_key))
        if strike is None or oi_value is None or volume_value is None:
            continue
        if oi_value < 0 or volume_value < 0:
            continue
        valid.append((strike, oi_value, volume_value))

    if not valid:
        return {
            "confirmed": False,
            "level": None,
            "oi_max_strikes": [],
            "volume_max_strikes": [],
            "common_strikes": [],
            "max_oi": None,
            "max_volume": None,
        }

    max_oi = max(item[1] for item in valid)
    max_volume = max(item[2] for item in valid)

    oi_strikes = sorted({item[0] for item in valid if item[1] == max_oi})
    volume_strikes = sorted({item[0] for item in valid if item[2] == max_volume})
    common = sorted(set(oi_strikes).intersection(volume_strikes))

    return {
        "confirmed": bool(common),
        "level": common[0] if common else None,
        "oi_max_strikes": oi_strikes,
        "volume_max_strikes": volume_strikes,
        "common_strikes": common,
        "max_oi": max_oi,
        "max_volume": max_volume,
    }


def calculate_support_resistance(rows, spot):
    """Calculate PE support below spot and CE resistance above spot.

    OI and Volume maxima are calculated independently. A level is confirmed
    only when at least one strike belongs to both maximum-strike sets.

    Also calculates extension levels from highest OI % change:
    - Extension Support: highest PE OI % change below spot
    - Extension Resistance: highest CE OI % change above spot
    """
    spot_value = _safe_float(spot)
    if spot_value is None or spot_value <= 0:
        return {
            "spot": spot_value,
            "support": None,
            "resistance": None,
            "extension_support": None,
            "extension_resistance": None,
            "support_details": _matching_maximum_strike([], "pe_oi_lakh", "pe_volume"),
            "resistance_details": _matching_maximum_strike([], "ce_oi_lakh", "ce_volume"),
        }

    pe_candidates = [
        row for row in rows
        if _safe_float(row.get("strike")) is not None
        and _safe_float(row.get("strike")) < spot_value
    ]
    ce_candidates = [
        row for row in rows
        if _safe_float(row.get("strike")) is not None
        and _safe_float(row.get("strike")) > spot_value
    ]

    support_details = _matching_maximum_strike(
        pe_candidates, "pe_oi_lakh", "pe_volume"
    )
    resistance_details = _matching_maximum_strike(
        ce_candidates, "ce_oi_lakh", "ce_volume"
    )

    # If multiple common strikes, pick the one closest to spot
    # (highest below for support, lowest above for resistance).
    if support_details["common_strikes"]:
        support_details["level"] = max(support_details["common_strikes"])
    if resistance_details["common_strikes"]:
        resistance_details["level"] = min(resistance_details["common_strikes"])

    # Extension of Support: highest PE OI % change below spot
    extension_support = None
    if pe_candidates:
        best_pe = max(
            pe_candidates,
            key=lambda r: _safe_float(r.get("pe_change_pct")) or -999999
        )
        if (_safe_float(best_pe.get("pe_change_pct")) or 0) > 0:
            extension_support = _safe_float(best_pe.get("strike"))

    # Extension of Resistance: highest CE OI % change above spot
    extension_resistance = None
    if ce_candidates:
        best_ce = max(
            ce_candidates,
            key=lambda r: _safe_float(r.get("ce_change_pct")) or -999999
        )
        if (_safe_float(best_ce.get("ce_change_pct")) or 0) > 0:
            extension_resistance = _safe_float(best_ce.get("strike"))

    return {
        "spot": spot_value,
        "support": support_details["level"],
        "resistance": resistance_details["level"],
        "extension_support": extension_support,
        "extension_resistance": extension_resistance,
        "support_details": support_details,
        "resistance_details": resistance_details,
    }


def store_option_chain_levels(instrument, chain_result):
    """Publish the latest option-chain levels for this instrument."""
    key = (
        str(instrument.get("security_id", "")),
        str(instrument.get("exchange_segment", ""))
    )
    calculated = calculate_support_resistance(
        chain_result.get("rows", []),
        chain_result.get("spot")
    )
    now_ist = datetime.now(ZoneInfo("Asia/Kolkata")).strftime(
        "%Y-%m-%d %H:%M:%S IST"
    )
    payload = {
        "security_id": key[0],
        "exchange_segment": key[1],
        "instrument_name": instrument.get("name") or instrument.get("symbol"),
        "status": "updated",
        "message": "Option chain updated",
        "spot": calculated["spot"],
        "support": calculated["support"],
        "resistance": calculated["resistance"],
        "extension_support": calculated.get("extension_support"),
        "extension_resistance": calculated.get("extension_resistance"),
        "support_details": calculated["support_details"],
        "resistance_details": calculated["resistance_details"],
        "expiry": chain_result.get("expiry"),
        "updated_at": now_ist,
    }
    with OPTION_CHAIN_LEVELS_LOCK:
        OPTION_CHAIN_LEVELS[key] = payload
    app.logger.info(
        "OPTION CHAIN LEVELS | %s | Spot: %s | Support: %s | Resistance: %s | ExtS: %s | ExtR: %s",
        payload["instrument_name"],
        payload["spot"],
        payload["support"],
        payload["resistance"],
        payload.get("extension_support"),
        payload.get("extension_resistance")
    )
    return payload


def mark_option_chain_levels_error(instrument, error):
    """Record a failed refresh so the frontend knows levels are unavailable."""
    key = (
        str(instrument.get("security_id", "")),
        str(instrument.get("exchange_segment", ""))
    )
    payload = {
        "security_id": key[0],
        "exchange_segment": key[1],
        "instrument_name": instrument.get("name") or instrument.get("symbol"),
        "status": "error",
        "message": "Option chain refresh failed",
        "error": str(error),
        "spot": None,
        "support": None,
        "resistance": None,
        "extension_support": None,
        "extension_resistance": None,
        "support_details": None,
        "resistance_details": None,
        "expiry": None,
        "updated_at": datetime.now(ZoneInfo("Asia/Kolkata")).strftime(
            "%Y-%m-%d %H:%M:%S IST"
        ),
    }
    with OPTION_CHAIN_LEVELS_LOCK:
        OPTION_CHAIN_LEVELS[key] = payload


def option_chain_refresh_worker(instrument, generation):
    """
    One background worker per currently opened Full Chart instrument.
    It logs immediately, then repeats every 15 seconds.
    """
    expiry = None
    instrument_label = (
        instrument.get("name")
        or instrument.get("symbol")
        or instrument.get("security_id")
    )

    app.logger.info(
        "Option Chain monitor started for %s. Refresh interval: %s seconds.",
        instrument_label,
        OPTION_CHAIN_REFRESH_SECONDS
    )

    while True:
        with option_chain_worker_lock:
            if generation != option_chain_worker_generation:
                app.logger.info(
                    "Option Chain monitor stopped for %s (instrument changed).",
                    instrument_label
                )
                return

        try:
            today = datetime.now(ZoneInfo("Asia/Kolkata")).date()

            # Resolve expiry at startup and again after that expiry has passed.
            if expiry is None or datetime.strptime(
                expiry, "%Y-%m-%d"
            ).date() < today:
                expiry = get_nearest_option_expiry(instrument)
                app.logger.info(
                    "Nearest option expiry for %s: %s",
                    instrument_label,
                    expiry
                )

            chain_result = fetch_and_log_option_chain(instrument, expiry)
            store_option_chain_levels(instrument, chain_result)

        except Exception as error:
            mark_option_chain_levels_error(instrument, error)
            app.logger.exception(
                "Option Chain refresh failed for %s: %s",
                instrument_label,
                error
            )

        socketio.sleep(OPTION_CHAIN_REFRESH_SECONDS)


def start_option_chain_monitor(instrument):
    """
    Start/reuse the option-chain background monitor for the selected chart.
    Opening the same instrument in another tab does not create another poller.
    """
    global option_chain_worker_generation
    global option_chain_worker_key

    if dhan_client is None:
        app.logger.warning(
            "Option Chain monitor not started: Dhan client is unavailable."
        )
        return

    worker_key = (
        str(instrument.get("security_id", "")),
        str(instrument.get("exchange_segment", ""))
    )

    with option_chain_worker_lock:
        if option_chain_worker_key == worker_key:
            return

        option_chain_worker_generation += 1
        generation = option_chain_worker_generation
        option_chain_worker_key = worker_key

    socketio.start_background_task(
        option_chain_refresh_worker,
        dict(instrument),
        generation
    )



# ==================================================
# LATEST OPTION CHAIN SUPPORT / RESISTANCE API
# ==================================================

@app.route("/api/chart/levels")
def chart_option_chain_levels():

    if not session.get("username"):
        return jsonify({"error": "Unauthorized"}), 401

    security_id = request.args.get("security_id", "").strip()
    exchange_segment = request.args.get("exchange_segment", "").strip()

    if not security_id or not exchange_segment:
        return jsonify({"error": "Security ID and exchange segment are required."}), 400

    if exchange_segment not in ("NSE_EQ", "BSE_EQ", "IDX_I"):
        return jsonify({"error": "Unsupported exchange segment."}), 400

    instrument = find_instrument(security_id, exchange_segment)
    if instrument is None:
        return jsonify({"error": "Instrument not found."}), 404

    key = (str(security_id), str(exchange_segment))
    with OPTION_CHAIN_LEVELS_LOCK:
        payload = OPTION_CHAIN_LEVELS.get(key)
        if payload is not None:
            payload = dict(payload)

    if payload is None:
        payload = {
            "security_id": key[0],
            "exchange_segment": key[1],
            "status": "waiting",
            "message": "Waiting for the first option-chain refresh",
            "spot": None,
            "support": None,
            "resistance": None,
            "support_details": None,
            "resistance_details": None,
            "expiry": None,
            "updated_at": None,
        }

    return jsonify(payload)


# ==================================================
# LIVE FEED EXCHANGE MAPPING
# ==================================================

def get_feed_exchange(exchange_segment):

    if exchange_segment == "NSE_EQ":
        return MarketFeed.NSE

    if exchange_segment == "BSE_EQ":
        return MarketFeed.BSE

    if exchange_segment == "IDX_I":
        return MarketFeed.IDX

    raise ValueError(
        "Unsupported exchange segment for live feed."
    )


# ==================================================
# LIVE FEED CALLBACKS
# ==================================================

def handle_market_message(feed_key, instance, message):

    if not message:
        return

    messages = message if isinstance(message, list) else [message]

    for item in messages:

        if not isinstance(item, dict):
            continue

        with feed_lock:

            current_key = active_feed_key

        if current_key != feed_key:
            continue

        ltp = (
            item.get("LTP")
            or item.get("ltp")
            or item.get("LastTradedPrice")
            or item.get("last_traded_price")
        )

        if ltp is None:
            continue

        try:

            ltp = float(ltp)

        except (ValueError, TypeError):
            continue

        socketio.emit(
            "market_tick",
            {
                "security_id": feed_key[0],
                "exchange_segment": feed_key[1],
                "ltp": ltp,
                "timestamp": int(time.time())
            }
        )


def handle_market_error(feed_key, instance, error):

    app.logger.error(
        "Dhan MarketFeed error: %s",
        error
    )

    with feed_lock:
        current_key = active_feed_key

    if current_key == feed_key:

        socketio.emit(
            "feed_status",
            {
                "status": "error",
                "message": str(error)
            }
        )


def handle_market_connect(feed_key, instance):

    with feed_lock:
        current_key = active_feed_key

    if current_key == feed_key:

        socketio.emit(
            "feed_status",
            {
                "status": "connected",
                "message": "Connected to Dhan live feed."
            }
        )


def handle_market_close(feed_key, instance):

    with feed_lock:
        current_key = active_feed_key

    if current_key == feed_key:

        socketio.emit(
            "feed_status",
            {
                "status": "disconnected",
                "message": "Dhan live feed disconnected."
            }
        )


# ==================================================
# START / REPLACE LIVE MARKET FEED
# ==================================================

def start_market_feed(instrument):

    global market_feed
    global active_feed_key

    if dhan_context is None:

        socketio.emit(
            "feed_status",
            {
                "status": "error",
                "message": "Dhan credentials are missing."
            }
        )

        return

    security_id = str(instrument["security_id"])

    exchange_segment = instrument["exchange_segment"]

    feed_exchange = get_feed_exchange(exchange_segment)

    feed_key = (
        security_id,
        exchange_segment
    )

    old_feed = None

    with feed_lock:

        if active_feed_key == feed_key and market_feed is not None:
            return

        old_feed = market_feed

        market_feed = None
        active_feed_key = feed_key

    if old_feed is not None:

        try:

            old_feed.close_connection()

        except Exception:

            app.logger.exception(
                "Unable to close previous Dhan feed."
            )

    socketio.emit(
        "feed_status",
        {
            "status": "connecting",
            "message": "Connecting to Dhan live feed..."
        }
    )

    try:

        instruments = [
            (
                feed_exchange,
                security_id,
                MarketFeed.Ticker
            )
        ]

        feed = MarketFeed(
            dhan_context,
            instruments,
            version="v2",
            on_connect=lambda instance: handle_market_connect(
                feed_key,
                instance
            ),
            on_message=lambda instance, message: handle_market_message(
                feed_key,
                instance,
                message
            ),
            on_close=lambda instance: handle_market_close(
                feed_key,
                instance
            ),
            on_error=lambda instance, error: handle_market_error(
                feed_key,
                instance,
                error
            )
        )

        with feed_lock:

            if active_feed_key != feed_key:
                return

            market_feed = feed

        feed.start()

    except Exception as error:

        app.logger.exception(
            "Unable to start Dhan live feed."
        )

        socketio.emit(
            "feed_status",
            {
                "status": "error",
                "message": str(error)
            }
        )


# ==================================================
# SOCKET.IO CONNECTION
# ==================================================

@socketio.on("connect")
def socket_connect(auth=None):

    if not session.get("username"):
        return False

    emit(
        "feed_status",
        {
            "status": "connected",
            "message": "Dashboard connected."
        }
    )


# ==================================================
# SOCKET.IO INSTRUMENT SELECTION
# ==================================================

@socketio.on("select_instrument")
def socket_select_instrument(payload):

    if not session.get("username"):
        return

    if not isinstance(payload, dict):
        return

    security_id = str(
        payload.get("security_id", "")
    ).strip()

    exchange_segment = str(
        payload.get("exchange_segment", "")
    ).strip()

    if not security_id or not exchange_segment:
        return

    try:

        instrument = find_instrument(
            security_id,
            exchange_segment
        )

        if instrument is None:

            emit(
                "feed_status",
                {
                    "status": "error",
                    "message": "Selected instrument is not valid."
                }
            )

            return

        start_market_feed(instrument)

    except Exception:

        app.logger.exception(
            "Unable to select live instrument."
        )

        emit(
            "feed_status",
            {
                "status": "error",
                "message": "Unable to subscribe to selected instrument."
            }
        )


# ==================================================
# HOME DASHBOARD
# ==================================================

@app.route("/home")
def home():

    if not session.get("username"):
        return redirect(url_for("login"))

    session["login_time"] = time.time()

    remaining = SESSION_TIMEOUT

    return render_template(
        "home.html",
        remaining=remaining
    )


# ==================================================
# LOGOUT
# ==================================================

@app.post("/logout")
def logout():

    session.clear()

    flash(
        "You have successfully logged out.",
        "info"
    )

    return redirect(url_for("login"))


# ======================================================
# FULL SCREEN CHART
# ======================================================

@app.route("/api/option-expiry")
def api_option_expiry():
    """Return the nearest option expiry for the given instrument."""
    if not session.get("username"):
        return jsonify({"error": "Unauthorized"}), 401

    security_id = request.args.get("security_id", "").strip()
    exchange_segment = request.args.get("exchange_segment", "").strip()

    if not security_id or not exchange_segment:
        return jsonify({"error": "security_id and exchange_segment required"}), 400

    if dhan_client is None:
        return jsonify({"error": "Dhan API not configured"}), 503

    try:
        instrument = find_instrument(security_id, exchange_segment)
        if instrument is None:
            return jsonify({"error": "Instrument not found"}), 404

        nearest = get_nearest_option_expiry(instrument)
        return jsonify({"expiry": nearest})

    except Exception as exc:
        app.logger.exception("API option-expiry failed")
        return jsonify({"error": str(exc)}), 500


@app.route("/chart/full", methods=["GET"])
def full_chart():

    if not session.get("username"):
        return redirect(url_for("login"))

    security_id = request.args.get(
        "security_id", ""
    ).strip()

    exchange_segment = request.args.get(
        "exchange_segment", ""
    ).strip()

    if not security_id or not exchange_segment:
        return "Invalid instrument selection.", 400

    try:

        instrument = find_instrument(
            security_id,
            exchange_segment
        )

        if instrument is None:
            return "Instrument not found.", 404

        # Read the actual name from the corrected instrument record.
        instrument_name = instrument.get("name", "").strip()

        # Fallback to trading symbol if name is empty or numeric.
        if not is_valid_instrument_name(instrument_name):

            instrument_name = instrument.get(
                "symbol", ""
            ).strip()

        app.logger.info(
            "=========================================="
        )

        app.logger.info(
            "FULL CHART INSTRUMENT"
        )

        app.logger.info(
            "Instrument Name: %s",
            instrument_name
        )

        app.logger.info(
            "Security ID: %s",
            security_id
        )

        app.logger.info(
            "Exchange Segment: %s",
            exchange_segment
        )

        app.logger.info(
            "Complete Instrument Record: %s",
            instrument
        )

        app.logger.info(
            "=========================================="
        )

        # Start the 15-second Option Chain logger for this Full Chart instrument.
        start_option_chain_monitor(instrument)

        # Resolve nearest option expiry so the full chart can display it.
        nearest_expiry = None
        try:
            if dhan_client is not None:
                nearest_expiry = get_nearest_option_expiry(instrument)
                app.logger.info(
                    "Nearest expiry for full chart %s: %s",
                    instrument_name,
                    nearest_expiry
                )
            else:
                app.logger.warning(
                    "Skipping nearest expiry: Dhan client not initialized."
                )
        except Exception as exc:
            app.logger.exception(
                "Unable to resolve nearest option expiry for full chart: %s",
                exc
            )

        return render_template(
            "full_chart.html",
            instrument=instrument,
            instrument_name=instrument_name,
            security_id=security_id,
            exchange_segment=exchange_segment,
            nearest_expiry=nearest_expiry or ""
        )
    except Exception:

        app.logger.exception(
            "Full screen chart loading failed."
        )

        return "Unable to load full screen chart.", 500


# ==================================================
# APPLICATION START
# ==================================================

print("\n========== REGISTERED FLASK ROUTES ==========")
print(app.url_map)
print("=============================================\n")


if __name__ == "__main__":

    socketio.run(
        app,
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False,
        allow_unsafe_werkzeug=True
    )
