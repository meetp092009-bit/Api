# -*- coding: utf-8 -*-
import os, time
import requests
import urllib3
from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from google.protobuf.json_format import MessageToDict

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Try both file names so it works whether you save as AccountPersonalShowInfo_pb2.py
# or the original AccountPersonalShow_pb2.py
try:
    import AccountPersonalShowInfo_pb2 as pb2
except ImportError:
    import AccountPersonalShow_pb2 as pb2

app = Flask(__name__)
from flask_cors import CORS

CORS(app, resources={r"/*": {"origins": "*"}})

# ============================================================
#  CONFIG
# ============================================================
MAIN_KEY = b'4>!?DMF*4U+:T$.4'
MAIN_IV  = b'tru1*eN!tIC.b}j~'

TOKEN_API = "https://frux-aio-omega.vercel.app/token"

# -------- FILL YOUR 3 REGION ACCOUNTS HERE --------
ACCOUNTS = {
    "IND": {"uid": "6935874649", "password": "FUCKUALAJKALJA_CODEX_IVPuxG"},
    "BR":  {"uid": "8524168816",  "B1E1049557C4EB5205199A69BF6483821D0B4B1F5A28654F802F8E8FA3E80EF2": "YOUR_BR_PASSWORD"},
    "BD":  {"uid": "8524168290",  "password": "FBF215F8F628320428E3CC2768C271796AF46B53CD7437B8D1C6AEB0089D09F1"},
}
# --------------------------------------------------

# Which account to use for each requested region
REGION_TO_ACCOUNT = {
    "IND": "IND",
    "BR":  "BR",
    "US":  "BR",
    "SAC": "BR",
    "NA":  "BR",
    "BD":  "BD",
}

# Server base URL per region (matches your spec)
REGION_TO_SERVER = {
    "IND": "https://clientbp.freefireind.in",
    "BR":  "https://client.us.freefiremobile.com",
    "US":  "https://client.us.freefiremobile.com",
    "SAC": "https://client.us.freefiremobile.com",
    "NA":  "https://client.us.freefiremobile.com",
    "BD":  "https://clientbp.ppmainecoonghj.com",
}
DEFAULT_SERVER = "https://clientbp.ppmainecoonghj.com"

# Order when region is NOT provided
DEFAULT_REGION_ORDER = ["IND", "BR", "BD"]

# ============================================================
#  TOKEN CACHE (in-memory, warm start only)
# ============================================================
_TOKEN_CACHE = {}

def get_jwt(account_name):
    """Fetch JWT from token API for the given account. Cached per warm lambda."""
    now = int(time.time())
    c = _TOKEN_CACHE.get(account_name)
    if c and c["expires_at"] > now + 30:
        return c["jwt"], c.get("serverUrl")

    acct = ACCOUNTS.get(account_name)
    if not acct or not acct.get("uid") or str(acct["uid"]).startswith("YOUR_"):
        raise Exception(f"Account '{account_name}' is not configured in app.py")

    r = requests.get(
        TOKEN_API,
        params={"uid": acct["uid"], "password": acct["password"]},
        timeout=8,
    )
    if r.status_code != 200:
        raise Exception(f"Token API HTTP {r.status_code}: {r.text[:200]}")

    data = r.json()
    jwt = data.get("token")
    if not jwt:
        raise Exception(f"Token API returned no token: {str(data)[:200]}")

    ttl = int(data.get("ttl", 3600))
    _TOKEN_CACHE[account_name] = {
        "jwt": jwt,
        "serverUrl": data.get("serverUrl"),
        "expires_at": now + ttl,
    }
    return jwt, data.get("serverUrl")


# ============================================================
#  PROTOBUF HELPERS (for the request payload)
# ============================================================
def vr(n):
    d = []
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        d.append(b)
        if not n: break
    return bytes(d)

def pb_encode(fields):
    p = bytearray()
    for f, v in fields.items():
        if isinstance(v, bool):
            p.extend(vr((f << 3) | 0)); p.extend(vr(1 if v else 0))
        elif isinstance(v, int):
            p.extend(vr((f << 3) | 0)); p.extend(vr(v))
        elif isinstance(v, str):
            d = v.encode(); p.extend(vr((f << 3) | 2)); p.extend(vr(len(d))); p.extend(d)
        elif isinstance(v, (bytes, bytearray)):
            d = bytes(v); p.extend(vr((f << 3) | 2)); p.extend(vr(len(d))); p.extend(d)
    return bytes(p)

def aes_enc(k, i, p):
    pl = 16 - (len(p) % 16)
    return AES.new(k, AES.MODE_CBC, i).encrypt(p + bytes([pl] * pl))

def aes_dec(k, i, c):
    d = AES.new(k, AES.MODE_CBC, i).decrypt(c)
    pl = d[-1]
    if 1 <= pl <= 16: d = d[:-pl]
    return d


# ============================================================
#  RESPONSE DECODING
# ============================================================
def _looks_valid(msg):
    try:
        try:
            if not msg.HasField("basic_info"):
                return False
        except ValueError:
            pass
        bi = msg.basic_info
        return bi.account_id != 0 and bi.level > 0
    except Exception:
        return False

def decode_response(raw):
    # 1) raw protobuf
    try:
        m = pb2.AccountPersonalShowInfo()
        m.ParseFromString(raw)
        if _looks_valid(m):
            return m, "raw"
    except Exception:
        pass
    # 2) AES with skip
    for skip in (0, 16, 32, 64):
        try:
            body = raw[skip:]
            if len(body) % 16 != 0:
                continue
            m = pb2.AccountPersonalShowInfo()
            m.ParseFromString(aes_dec(MAIN_KEY, MAIN_IV, body))
            if _looks_valid(m):
                return m, f"aes_skip_{skip}"
        except Exception:
            pass
    # 3) raw with skip
    for skip in (16, 32, 64):
        try:
            m = pb2.AccountPersonalShowInfo()
            m.ParseFromString(raw[skip:])
            if _looks_valid(m):
                return m, f"raw_skip_{skip}"
        except Exception:
            pass
    return None, "failed"


# ============================================================
#  NETWORK
# ============================================================
def fetch_player(target_uid, jwt, server_base):
    url = server_base.rstrip("/") + "/GetPlayerPersonalShow"
    payload = pb_encode({1: int(target_uid), 2: 7})
    body = aes_enc(MAIN_KEY, MAIN_IV, payload)
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB56",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    r = requests.post(url, data=body, headers=headers, timeout=12, verify=False)
    if r.status_code != 200:
        raise Exception(f"GetPlayerPersonalShow HTTP {r.status_code}: {r.text[:200]}")
    return r.content


# ============================================================
#  FORMAT
# ============================================================
def to_dict(msg):
    try:
        d = MessageToDict(msg, preserving_proto_field_name=True,
                          always_print_fields_with_no_presence=True)
    except TypeError:
        d = MessageToDict(msg, preserving_proto_field_name=True,
                          including_default_value_fields=True)
    # human-readable timestamps
    bi = d.get("basic_info")
    if isinstance(bi, dict):
        for field in ("create_at", "last_login_at", "return_at", "veteran_expire_time"):
            v = bi.get(field)
            if not v: continue
            try:
                ts = int(v)
                if ts > 10**12: ts //= 1000
                if ts > 0:
                    bi[f"{field}_readable"] = time.strftime(
                        "%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))
            except Exception:
                pass
    return d


# ============================================================
#  ROUTES
# ============================================================
@app.route("/")
def root():
    return jsonify({
        "name": "FF All-Region Info API",
        "endpoint": "/info?uid={uid}&region={region}",
        "regions": list(REGION_TO_ACCOUNT.keys()),
        "account_map": REGION_TO_ACCOUNT,
        "note": "Omit region to auto-try IND -> BR -> BD",
    })

@app.route("/health")
def health():
    return jsonify({"ok": True, "time": int(time.time())})

@app.route("/info")
def info():
    uid = request.args.get("uid", "").strip()
    region = request.args.get("region", "").strip().upper()

    if not uid or not uid.isdigit():
        return jsonify({"success": False, "error": "Missing or invalid uid"}), 400

    if region and region not in REGION_TO_ACCOUNT:
        return jsonify({
            "success": False,
            "error": f"Unknown region '{region}'",
            "valid": list(REGION_TO_ACCOUNT.keys()),
        }), 400

    regions_to_try = [region] if region else DEFAULT_REGION_ORDER
    errors = []

    for r in regions_to_try:
        account_name = REGION_TO_ACCOUNT[r]
        server = REGION_TO_SERVER.get(r, DEFAULT_SERVER)
        try:
            jwt, token_server = get_jwt(account_name)
            if token_server:
                server = token_server.rstrip("/")

            raw = fetch_player(uid, jwt, server)
            msg, method = decode_response(raw)
            if not msg:
                raise Exception(f"decode failed (method={method})")

            return jsonify({
                "success": True,
                "uid": uid,
                "region": r,
                "account_used": account_name,
                "server": server,
                "decode_method": method,
                "data": to_dict(msg),
            })
        except Exception as e:
            errors.append({"region": r, "account": account_name, "error": str(e)})
            continue

    return jsonify({
        "success": False,
        "error": "All attempted regions failed",
        "details": errors,
    }), 502


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5008)), debug=False)# -*- coding: utf-8 -*-
import os, time
import requests
import urllib3
from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from google.protobuf.json_format import MessageToDict

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Try both file names so it works whether you save as AccountPersonalShowInfo_pb2.py
# or the original AccountPersonalShow_pb2.py
try:
    import AccountPersonalShowInfo_pb2 as pb2
except ImportError:
    import AccountPersonalShow_pb2 as pb2

app = Flask(__name__)

# ============================================================
#  CONFIG
# ============================================================
MAIN_KEY = b'4>!?DMF*4U+:T$.4'
MAIN_IV  = b'tru1*eN!tIC.b}j~'

TOKEN_API = "https://frux-aio-omega.vercel.app/token"

# -------- FILL YOUR 3 REGION ACCOUNTS HERE --------
ACCOUNTS = {
    "IND": {"uid": "YOUR_IND_UID", "password": "YOUR_IND_PASSWORD"},
    "BR":  {"uid": "YOUR_BR_UID",  "password": "YOUR_BR_PASSWORD"},
    "BD":  {"uid": "YOUR_BD_UID",  "password": "YOUR_BD_PASSWORD"},
}
# --------------------------------------------------

# Which account to use for each requested region
REGION_TO_ACCOUNT = {
    "IND": "IND",
    "BR":  "BR",
    "US":  "BR",
    "SAC": "BR",
    "NA":  "BR",
    "BD":  "BD",
}

# Server base URL per region (matches your spec)
REGION_TO_SERVER = {
    "IND": "https://clientbp.freefireind.in",
    "BR":  "https://client.us.freefiremobile.com",
    "US":  "https://client.us.freefiremobile.com",
    "SAC": "https://client.us.freefiremobile.com",
    "NA":  "https://client.us.freefiremobile.com",
    "BD":  "https://clientbp.ppmainecoonghj.com",
}
DEFAULT_SERVER = "https://clientbp.ppmainecoonghj.com"

# Order when region is NOT provided
DEFAULT_REGION_ORDER = ["IND", "BR", "BD"]

# ============================================================
#  TOKEN CACHE (in-memory, warm start only)
# ============================================================
_TOKEN_CACHE = {}

def get_jwt(account_name):
    """Fetch JWT from token API for the given account. Cached per warm lambda."""
    now = int(time.time())
    c = _TOKEN_CACHE.get(account_name)
    if c and c["expires_at"] > now + 30:
        return c["jwt"], c.get("serverUrl")

    acct = ACCOUNTS.get(account_name)
    if not acct or not acct.get("uid") or str(acct["uid"]).startswith("YOUR_"):
        raise Exception(f"Account '{account_name}' is not configured in app.py")

    r = requests.get(
        TOKEN_API,
        params={"uid": acct["uid"], "password": acct["password"]},
        timeout=8,
    )
    if r.status_code != 200:
        raise Exception(f"Token API HTTP {r.status_code}: {r.text[:200]}")

    data = r.json()
    jwt = data.get("token")
    if not jwt:
        raise Exception(f"Token API returned no token: {str(data)[:200]}")

    ttl = int(data.get("ttl", 3600))
    _TOKEN_CACHE[account_name] = {
        "jwt": jwt,
        "serverUrl": data.get("serverUrl"),
        "expires_at": now + ttl,
    }
    return jwt, data.get("serverUrl")


# ============================================================
#  PROTOBUF HELPERS (for the request payload)
# ============================================================
def vr(n):
    d = []
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        d.append(b)
        if not n: break
    return bytes(d)

def pb_encode(fields):
    p = bytearray()
    for f, v in fields.items():
        if isinstance(v, bool):
            p.extend(vr((f << 3) | 0)); p.extend(vr(1 if v else 0))
        elif isinstance(v, int):
            p.extend(vr((f << 3) | 0)); p.extend(vr(v))
        elif isinstance(v, str):
            d = v.encode(); p.extend(vr((f << 3) | 2)); p.extend(vr(len(d))); p.extend(d)
        elif isinstance(v, (bytes, bytearray)):
            d = bytes(v); p.extend(vr((f << 3) | 2)); p.extend(vr(len(d))); p.extend(d)
    return bytes(p)

def aes_enc(k, i, p):
    pl = 16 - (len(p) % 16)
    return AES.new(k, AES.MODE_CBC, i).encrypt(p + bytes([pl] * pl))

def aes_dec(k, i, c):
    d = AES.new(k, AES.MODE_CBC, i).decrypt(c)
    pl = d[-1]
    if 1 <= pl <= 16: d = d[:-pl]
    return d


# ============================================================
#  RESPONSE DECODING
# ============================================================
def _looks_valid(msg):
    try:
        try:
            if not msg.HasField("basic_info"):
                return False
        except ValueError:
            pass
        bi = msg.basic_info
        return bi.account_id != 0 and bi.level > 0
    except Exception:
        return False

def decode_response(raw):
    # 1) raw protobuf
    try:
        m = pb2.AccountPersonalShowInfo()
        m.ParseFromString(raw)
        if _looks_valid(m):
            return m, "raw"
    except Exception:
        pass
    # 2) AES with skip
    for skip in (0, 16, 32, 64):
        try:
            body = raw[skip:]
            if len(body) % 16 != 0:
                continue
            m = pb2.AccountPersonalShowInfo()
            m.ParseFromString(aes_dec(MAIN_KEY, MAIN_IV, body))
            if _looks_valid(m):
                return m, f"aes_skip_{skip}"
        except Exception:
            pass
    # 3) raw with skip
    for skip in (16, 32, 64):
        try:
            m = pb2.AccountPersonalShowInfo()
            m.ParseFromString(raw[skip:])
            if _looks_valid(m):
                return m, f"raw_skip_{skip}"
        except Exception:
            pass
    return None, "failed"


# ============================================================
#  NETWORK
# ============================================================
def fetch_player(target_uid, jwt, server_base):
    url = server_base.rstrip("/") + "/GetPlayerPersonalShow"
    payload = pb_encode({1: int(target_uid), 2: 7})
    body = aes_enc(MAIN_KEY, MAIN_IV, payload)
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB56",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    r = requests.post(url, data=body, headers=headers, timeout=12, verify=False)
    if r.status_code != 200:
        raise Exception(f"GetPlayerPersonalShow HTTP {r.status_code}: {r.text[:200]}")
    return r.content


# ============================================================
#  FORMAT
# ============================================================
def to_dict(msg):
    try:
        d = MessageToDict(msg, preserving_proto_field_name=True,
                          always_print_fields_with_no_presence=True)
    except TypeError:
        d = MessageToDict(msg, preserving_proto_field_name=True,
                          including_default_value_fields=True)
    # human-readable timestamps
    bi = d.get("basic_info")
    if isinstance(bi, dict):
        for field in ("create_at", "last_login_at", "return_at", "veteran_expire_time"):
            v = bi.get(field)
            if not v: continue
            try:
                ts = int(v)
                if ts > 10**12: ts //= 1000
                if ts > 0:
                    bi[f"{field}_readable"] = time.strftime(
                        "%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))
            except Exception:
                pass
    return d


# ============================================================
#  ROUTES
# ============================================================
@app.route("/")
def root():
    return jsonify({
        "name": "FF All-Region Info API",
        "endpoint": "/info?uid={uid}&region={region}",
        "regions": list(REGION_TO_ACCOUNT.keys()),
        "account_map": REGION_TO_ACCOUNT,
        "note": "Omit region to auto-try IND -> BR -> BD",
    })

@app.route("/health")
def health():
    return jsonify({"ok": True, "time": int(time.time())})

@app.route("/info")
def info():
    uid = request.args.get("uid", "").strip()
    region = request.args.get("region", "").strip().upper()

    if not uid or not uid.isdigit():
        return jsonify({"success": False, "error": "Missing or invalid uid"}), 400

    if region and region not in REGION_TO_ACCOUNT:
        return jsonify({
            "success": False,
            "error": f"Unknown region '{region}'",
            "valid": list(REGION_TO_ACCOUNT.keys()),
        }), 400

    regions_to_try = [region] if region else DEFAULT_REGION_ORDER
    errors = []

    for r in regions_to_try:
        account_name = REGION_TO_ACCOUNT[r]
        server = REGION_TO_SERVER.get(r, DEFAULT_SERVER)
        try:
            jwt, token_server = get_jwt(account_name)
            if token_server:
                server = token_server.rstrip("/")

            raw = fetch_player(uid, jwt, server)
            msg, method = decode_response(raw)
            if not msg:
                raise Exception(f"decode failed (method={method})")

            return jsonify({
                "success": True,
                "uid": uid,
                "region": r,
                "account_used": account_name,
                "server": server,
                "decode_method": method,
                "data": to_dict(msg),
            })
        except Exception as e:
            errors.append({"region": r, "account": account_name, "error": str(e)})
            continue

    return jsonify({
        "success": False,
        "error": "All attempted regions failed",
        "details": errors,
    }), 502


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5008)), debug=False)