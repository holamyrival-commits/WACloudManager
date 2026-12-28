# -*- coding: utf-8 -*-
"""Minimal VMOS Cloud WhatsApp dashboard: Live, switch WA profile, and add WA profile.

Run in Pyto, then open the printed localhost URL in Safari.
API credentials remain in the browser form and are not written to disk.
The dashboard manages Android managed profiles on ONE cloud-phone instance.
The 100-profile limit is an application cap; Android/VMOS may impose lower limits (AOSP Android 10 allows one managed profile per parent user).
"""

import hashlib
import json
import re
import shlex
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

BASE_URL = "https://api.vmoscloud.com"
ASYNC_CMD_PATH = "/vcpcloud/api/padApi/asyncCmd"
TASK_DETAIL_PATH = "/vcpcloud/api/padApi/padTaskDetail"
STS_TOKEN_PATH = "/vcpcloud/api/padApi/stsTokenByPadCode"
WA_PACKAGE = "com.whatsapp.w4b"
WA_COMPONENT = "com.whatsapp.w4b/com.whatsapp.Main"

# Known profiles from the user's VMOS instance. Sync updates this list from Android.
PROFILES = {
    17: "WA 1", 18: "WA 2", 19: "WA 3", 20: "WA 4", 21: "WA 5",
    22: "WA 6", 23: "WA 7", 24: "WA Extra 1", 25: "WA Extra 2",
    26: "WA Extra 3",
}
PROFILE_LOCK = threading.RLock()
PROFILE_CREATE_LOCK = threading.Lock()  # Serialize profile creation to prevent overlapping Android user IDs.
PROFILE_SYNCED = False
MIN_MANAGED_USER_ID = 10  # Android 10 user IDs start at 10; IDs 10..16 are accepted only if flagged managed.
LEGACY_PROFILE_ID_FLOOR = 17  # Preserve the existing dashboard's previously managed IDs.
MAX_MANAGED_PROFILES = 100  # Dashboard cap; actual Android/VMOS capacity may be lower.


def compact_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def make_signature(secret_key, timestamp, path, body_text):
    raw = f"{secret_key}{timestamp}{path}{body_text}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def api_post(credentials, path, payload, timeout=40):
    access_key = credentials.get("access_key", "").strip()
    secret_key = credentials.get("secret_key", "").strip()
    if not access_key or not secret_key:
        raise ValueError("Access Key dan Secret Key wajib diisi.")

    body_text = compact_json(payload)
    timestamp = str(int(time.time()))
    signature = make_signature(secret_key, timestamp, path, body_text)
    headers = {
        "X-Access-Key": access_key,
        "X-Timestamp": timestamp,
        "X-Sign": signature,
        "Content-Type": "application/json",
        "Accept-Language": "en",
        "Accept": "application/json",
    }
    request = Request(BASE_URL + path, data=body_text.encode("utf-8"), headers=headers, method="POST")
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
            status = response.status
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            error_body = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            error_body = {}
        code = str(error_body.get("code", "")) if isinstance(error_body, dict) else ""
        message = str(error_body.get("msg", raw[:1000])) if isinstance(error_body, dict) else raw[:1000]
        if code == "1116":
            message = "IP publik jaringan Pyto belum masuk API IP Whitelist VMOS. Tambahkan IP keluar jaringan yang dipakai, lalu tes lagi."
        elif code == "2031":
            message = "Access Key ID tidak dikenali. Periksa AK di VMOS Cloud > Developer > API."
        elif code == "2032":
            message = "Header autentikasi VMOS tidak lengkap. Periksa versi API dan kredensial."
        elif code == "2033":
            message = "Waktu perangkat meleset atau timestamp tidak valid. Aktifkan tanggal dan waktu otomatis di iPhone."
        elif code == "2019":
            message = "Tanda tangan API tidak cocok. Periksa Secret Access Key dan jangan menambah spasi saat menyalin."
        raise RuntimeError(f"VMOS API HTTP {exc.code} (kode {code or 'tidak diketahui'}): {message}") from exc
    except (TimeoutError, socket.timeout) as exc:
        raise RuntimeError(f"VMOS API tidak merespons dalam {timeout} detik. Periksa internet, whitelist IP, status instance, lalu coba lagi.") from exc
    except URLError as exc:
        raise RuntimeError(f"Koneksi ke VMOS API gagal: {exc.reason}") from exc

    try:
        result = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Respons VMOS bukan JSON (HTTP {status}): {raw[:600]}") from exc
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status}: {result}")
    if not isinstance(result, dict):
        raise RuntimeError(f"Format respons VMOS tidak sesuai: {result}")
    if str(result.get("code", "")) != "200":
        code = str(result.get("code", ""))
        message = str(result.get("msg", "Tidak ada pesan"))
        if code == "1116":
            message = "IP publik jaringan Pyto belum masuk API IP Whitelist VMOS. Tambahkan IP keluar jaringan Pyto pada konsol VMOS."
        elif code == "2031":
            message = "Access Key ID tidak dikenali. Periksa AK di VMOS Cloud > Developer > API."
        elif code == "2032":
            message = "Header autentikasi API tidak lengkap."
        elif code == "2033":
            message = "Timestamp tidak valid. Aktifkan tanggal dan waktu otomatis di iPhone."
        elif code == "2019":
            message = "Signature tidak cocok. Periksa Secret Access Key yang ditempel."
        raise RuntimeError(f"VMOS menolak permintaan (kode {code}): {message}")
    return result


def first_task(response):
    data = response.get("data")
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return data[0]
    if isinstance(data, dict):
        return data
    raise RuntimeError(f"VMOS tidak mengembalikan detail task: {response}")


def task_output(item):
    parts = []
    for key in ("taskResult", "stdout", "result", "cmdResult", "taskContent", "errorMsg"):
        value = item.get(key)
        if value not in (None, "", [], {}):
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False)
            text = str(value)
            if text not in parts:
                parts.append(text)
    return "\n".join(parts).strip()


def submit_shell(credentials, command, timeout=45, allow_failed_task=False):
    """Submit one ADB command and wait for its VMOS task to finish."""
    pad_code = credentials.get("pad_code", "").strip()
    if not pad_code:
        raise ValueError("Pad Code wajib diisi.")
    response = api_post(credentials, ASYNC_CMD_PATH, {
        "padCodes": [pad_code],
        "scriptContent": command,
    })
    task = first_task(response)
    if str(task.get("vmStatus", "1")) == "0":
        raise RuntimeError("Cloud phone VMOS sedang offline.")
    task_id = task.get("taskId")
    if task_id is None:
        raise RuntimeError(f"VMOS tidak mengembalikan taskId: {task}")

    deadline = time.time() + timeout
    latest = {}
    while time.time() < deadline:
        time.sleep(1.0)
        detail = api_post(credentials, TASK_DETAIL_PATH, {"taskIds": [int(task_id)]})
        latest = first_task(detail)
        try:
            state = int(latest.get("taskStatus", 0))
        except (TypeError, ValueError):
            state = 0
        if state == 3:
            return task_output(latest), latest
        if state in (-1, -2, -3, -4):
            if allow_failed_task:
                return task_output(latest), latest
            raise RuntimeError(task_output(latest) or f"Task VMOS berakhir dengan status {state} (task {task_id}).")
    raise TimeoutError(f"Task VMOS belum selesai. Task ID: {task_id}. Cek VMOS lalu sinkronkan ulang.")


def shell(command):
    """Quote an entire command for su -c on Android's shell."""
    return "su -c " + shlex.quote(command)


def valid_profile_id(value):
    try:
        user_id = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Android User ID tidak valid.") from exc
    if user_id < MIN_MANAGED_USER_ID:
        raise ValueError("Profil ini dilindungi. Dashboard hanya mengelola profil yang terdeteksi di inventori dan melindungi user sistem.")
    with PROFILE_LOCK:
        if user_id not in PROFILES:
            raise ValueError("Profil belum terdaftar. Tekan Sinkronkan Profil terlebih dahulu.")
    return user_id


def validate_profile_name(value):
    name = str(value or "").strip()
    if not 2 <= len(name) <= 32:
        raise ValueError("Nama profil harus terdiri dari 2–32 karakter.")
    if any(ord(ch) < 32 for ch in name):
        raise ValueError("Nama profil tidak boleh berisi karakter kontrol.")
    if ":" in name:
        raise ValueError("Nama profil tidak boleh mengandung titik dua (:), karena Android memakai karakter itu sebagai pemisah inventori.")
    return name


def build_batch_profile_names(base_name, count=5):
    """Build a predictable consecutive set, e.g. 'WA 11' -> WA 11..WA 15."""
    base = validate_profile_name(base_name)
    match = re.fullmatch(r"(.+?)\s+(\d+)", base)
    if match:
        prefix = match.group(1).rstrip()
        start = int(match.group(2))
    else:
        prefix = base
        start = 1
    names = [validate_profile_name(f"{prefix} {start + offset}") for offset in range(count)]
    if len({name.casefold() for name in names}) != count:
        raise ValueError("Nama profil batch harus unik.")
    return names


def create_managed_profile(credentials, name):
    """Create one Android managed profile and install WhatsApp Business for it."""
    create_command = shell(f"pm create-user --profileOf 0 --managed {shlex.quote(name)}")
    output, item = submit_shell(credentials, create_command)
    match = re.search(r"created user id\s+(\d+)", output, re.IGNORECASE)
    if not match:
        low_output = (output or "").lower()
        if any(term in low_output for term in ("cannot add more profiles", "maximum number of users", "max users", "error:", "user limit")):
            raise RuntimeError((output or "Android/VMOS menolak pembuatan profil.") + "\nBatas aktual perangkat/ROM mungkin lebih rendah dari 100.")
        raise RuntimeError("Perintah selesai tetapi ID user baru tidak ditemukan pada output VMOS: " + (output or "(output kosong)"))
    uid = int(match.group(1))
    if uid < MIN_MANAGED_USER_ID:
        raise RuntimeError(f"Android mengembalikan ID yang tidak diizinkan: {uid}.")
    with PROFILE_LOCK:
        PROFILES[uid] = name
    try:
        install_output, _ = submit_shell(credentials, shell(f"pm install-existing --user {uid} {shlex.quote(WA_PACKAGE)}"))
    except Exception as install_error:
        install_output = str(install_error)
    return {
        "user_id": uid,
        "name": name,
        "installed": False,
        "install_output": install_output,
        "output": (output + "\n" + install_output).strip(),
        "task": item,
    }


def inventory_command():
    # Read the Android user list and mark whether WhatsApp Business is installed per user.
    inner = (
        'OUT=$(pm list users 2>&1); printf "%s\\n" "$OUT"; '
        'printf "%s\\n" "$OUT" | while IFS= read -r LINE; do '
        'ID=$(printf "%s\\n" "$LINE" | sed -n "s/.*UserInfo{\\([0-9][0-9]*\\):.*/\\1/p"); '
        'if [ -n "$ID" ] && [ "$ID" -ge 10 ] 2>/dev/null; then '
        f'if pm list packages --user "$ID" {shlex.quote(WA_PACKAGE)} 2>/dev/null | grep -q {shlex.quote("package:" + WA_PACKAGE)}; then '
        'echo "WA_INSTALLED:$ID"; else echo "WA_MISSING:$ID"; fi; '
        'fi; done'
    )
    return shell(inner)


def parse_inventory(output):
    users = {}
    installed = set()
    missing = set()
    for match in re.finditer(r"UserInfo\{(\d+):([^:}]*)(?::([0-9a-fA-F]+))?\}", output or ""):
        uid = int(match.group(1))
        name = match.group(2).strip() or f"WA {uid}"
        flags_text = match.group(3) or ""
        try:
            is_managed_profile = bool(int(flags_text, 16) & 0x20)
        except ValueError:
            is_managed_profile = False
        # Keep the legacy 17+ inventory behavior. For Android 10 IDs 10..16,
        # require the MANAGED_PROFILE flag so ordinary/system users stay hidden.
        if uid >= LEGACY_PROFILE_ID_FLOOR or (uid >= MIN_MANAGED_USER_ID and is_managed_profile):
            users[uid] = name
    for match in re.finditer(r"WA_INSTALLED:(\d+)", output or ""):
        installed.add(int(match.group(1)))
    for match in re.finditer(r"WA_MISSING:(\d+)", output or ""):
        missing.add(int(match.group(1)))
    return users, installed, missing


def sync_profiles(credentials):
    global PROFILE_SYNCED
    output, item = submit_shell(credentials, inventory_command())
    users, installed, missing = parse_inventory(output)
    with PROFILE_LOCK:
        PROFILES.clear()
        PROFILES.update(users)
        PROFILE_SYNCED = True
    return {
        "profiles": [
            {"id": uid, "name": name, "installed": uid in installed, "missing": uid in missing}
            for uid, name in sorted(users.items())
        ],
        "raw": output,
        "task": item,
    }


def open_profile_command(user_id):
    # Open WhatsApp Business in the selected managed profile and verify foreground user.
    uid = int(user_id)
    inner = f'''TARGET_UID={uid}
PKG={shlex.quote(WA_PACKAGE)}
echo "TARGET_USER:$TARGET_UID"
echo "TARGET_PACKAGE:$PKG"

# Refuse stale or deleted IDs before attempting a launch.
USER_LINE=$(pm list users 2>&1 | grep -F "UserInfo{{$TARGET_UID:")
if [ -z "$USER_LINE" ]; then
  echo "TARGET_USER_NOT_FOUND:$TARGET_UID"
  exit 20
fi
printf '%s\\n' "$USER_LINE"

# Start the managed profile explicitly. Some Android builds keep an existing
# profile stopped even though it is still listed in the user inventory.
START_USER_OUT=$(am start-user -w "$TARGET_UID" 2>&1)
echo "START_USER_RESULT:$START_USER_OUT"

# Ensure the package is available to this profile only.
PKG_LIST=$(pm list packages --user "$TARGET_UID" 2>&1)
if ! printf '%s\\n' "$PKG_LIST" | grep -Fqx "package:$PKG"; then
  echo "PACKAGE_NOT_LISTED_FOR_USER:$TARGET_UID"
  INSTALL_OUT=$(pm install-existing --user "$TARGET_UID" "$PKG" 2>&1)
  printf '%s\\n' "$INSTALL_OUT"
  PKG_LIST=$(pm list packages --user "$TARGET_UID" 2>&1)
  if ! printf '%s\\n' "$PKG_LIST" | grep -Fqx "package:$PKG"; then
    echo "WA_LAUNCH_FAILED:PACKAGE_NOT_INSTALLED_FOR_TARGET_USER"
    exit 21
  fi
fi

pm enable --user "$TARGET_UID" "$PKG" 2>&1 || true

# Resolve the actual launcher component for the selected profile.
COMP=$(cmd package resolve-activity --brief --user "$TARGET_UID" -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "$PKG" 2>&1 | grep -F "$PKG/" | tail -n 1)
if [ -z "$COMP" ]; then
  COMP=$(pm resolve-activity --brief --user "$TARGET_UID" -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "$PKG" 2>&1 | grep -F "$PKG/" | tail -n 1)
fi

verify_foreground() {{
  sleep 2
  TOP=$(dumpsys activity activities 2>&1 | grep -E 'mResumedActivity|topResumedActivity|mFocusedActivity' | tail -n 8)
  echo "FOREGROUND_CHECK_BEGIN"
  printf '%s\\n' "$TOP"
  echo "FOREGROUND_CHECK_END"
  echo "FOREGROUND_USER_PATTERN:u${{TARGET_UID}}(a[0-9]+)?"
  if printf '%s\\n' "$TOP" | grep -F "$PKG/" >/dev/null 2>&1 && printf '%s\\n' "$TOP" | grep -Eq "u${{TARGET_UID}}(a[0-9]+)?([[:space:]]|$)"; then
    echo "WA_LAUNCH_OK:VERIFIED:USER:$TARGET_UID"
    return 0
  fi
  return 1
}}

if [ -n "$COMP" ]; then
  echo "LAUNCH_METHOD:RESOLVED_COMPONENT"
  echo "RESOLVED_COMPONENT:$COMP"
  START_OUT=$(am start --user "$TARGET_UID" -n "$COMP" 2>&1)
  printf '%s\\n' "$START_OUT"
  if ! printf '%s\\n' "$START_OUT" | grep -Eqi 'Error:|Exception|unable to start'; then
    if verify_foreground; then exit 0; fi
  fi
else
  echo "RESOLVED_COMPONENT:NONE"
fi

# Fallback to Android's implicit launcher resolution, without ActivityManager -W.
echo "LAUNCH_METHOD:IMPLICIT_USER_LAUNCH"
START_OUT=$(am start --user "$TARGET_UID" -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "$PKG" 2>&1)
printf '%s\\n' "$START_OUT"
if ! printf '%s\\n' "$START_OUT" | grep -Eqi 'Error:|Exception|unable to start'; then
  if verify_foreground; then exit 0; fi
fi

# Last fallback for Android builds whose package resolver is incomplete.
echo "LAUNCH_METHOD:MONKEY_USER"
MONKEY_OUT=$(monkey --user "$TARGET_UID" -p "$PKG" 1 2>&1)
printf '%s\\n' "$MONKEY_OUT"
if printf '%s\\n' "$MONKEY_OUT" | grep -Eqi 'Events injected: 1|Starting: Intent'; then
  if verify_foreground; then exit 0; fi
fi

echo "WA_LAUNCH_FAILED:FOREGROUND_NOT_VERIFIED"
echo "TARGET_PACKAGE_LIST:$(printf '%s' "$PKG_LIST" | tr '\\n' ' ')"
echo "TARGET_USER_INFO:$USER_LINE"
exit 22
'''
    return shell(inner)

HTML_PAGE = r'''<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="theme-color" content="#101522"><title>VMOS WA Dashboard v35</title>
<style>
:root{color-scheme:dark;--bg:#0d1220;--panel:#171e2d;--line:#2b3549;--muted:#9ba8bc;--text:#f2f5fb;--accent:#5b9cff;--green:#27c78a;--red:#ff6c78;--amber:#efbc64}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(150deg,#111a2b,#0d1220 55%);color:var(--text);font:15px -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;min-height:100vh}
main{max-width:760px;margin:0 auto;padding:20px 14px 48px}.head{padding:8px 3px 15px}.eyebrow{color:#87b6ff;font-size:11px;font-weight:800;letter-spacing:1.4px;text-transform:uppercase}.head h1{font-size:26px;line-height:1.15;margin:8px 0}.head p{color:var(--muted);line-height:1.5;margin:0;font-size:13px}
.panel{background:rgba(23,30,45,.97);border:1px solid var(--line);border-radius:16px;padding:15px;margin:13px 0;box-shadow:0 10px 28px rgba(0,0,0,.15)}h2{font-size:16px;margin:0 0 12px}.field{display:block;margin:10px 0}.field span{display:block;color:#b9c5d7;font-size:12px;margin:0 0 6px}.field input,.field select{width:100%;height:44px;border:1px solid #39465d;border-radius:10px;background:#0f1624;color:#fff;padding:0 11px;font-size:14px;outline:none}.field input:focus,.field select:focus{border-color:var(--accent)}
button{border:0;border-radius:10px;min-height:42px;padding:10px 13px;font-size:13px;font-weight:750;color:white;background:#315f9f;cursor:pointer}button:disabled{opacity:.4;cursor:wait}.wide{width:100%;margin-top:7px}.secondary{background:#344258}.green{background:#226e5e}.red{background:#853944}.amber{background:#785a27}.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.row>*{flex:1}.hint{font-size:11px;color:var(--muted);line-height:1.5;margin:8px 0 0}.muted{color:var(--muted)}.status{margin-top:11px;padding:11px;border:1px solid var(--line);border-radius:11px;background:#101725;color:#c5d0e0;font-size:12px;line-height:1.45;white-space:pre-wrap;overflow-wrap:anywhere;min-height:42px}.status.good{border-color:#236d55;color:#a6f0d0}.status.bad{border-color:#7e3540;color:#ffb2b8}.status.warn{border-color:#775a2b;color:#f1d29a}
.screenWrap{margin-top:10px;background:#080c13;border:1px solid #2b3549;border-radius:13px;min-height:175px;display:flex;align-items:center;justify-content:center;overflow:hidden;position:relative}.screenWrap img{display:none;max-width:100%;max-height:70vh;width:auto;height:auto;object-fit:contain;cursor:crosshair;touch-action:manipulation}.placeholder{padding:28px 14px;text-align:center;color:var(--muted);font-size:13px}.screenTools{display:flex;gap:7px;flex-wrap:wrap;margin-top:9px}.screenTools button{flex:1;min-width:90px}.counts{display:flex;gap:7px;flex-wrap:wrap;margin:0 0 12px}.pill{background:#101725;border:1px solid var(--line);border-radius:30px;padding:6px 10px;font-size:11px;color:#c4d0df}.profileList{display:grid;grid-template-columns:1fr;gap:9px}.profile{border:1px solid #2a374c;border-radius:13px;background:#111a29;padding:11px}.profileTop{display:flex;gap:10px;justify-content:space-between;align-items:center}.pname{font-size:14px;font-weight:800;overflow-wrap:anywhere}.uid{font-size:11px;color:var(--muted);margin-top:4px}.pstate{font-size:10px;margin-top:7px;color:#9daec5}.pstate.ok{color:#84e2bd}.pstate.miss{color:#f0c47c}.actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}.actions button{flex:1;min-width:70px;min-height:36px;padding:8px 9px;font-size:11px}.actions .open{background:#226e5e}.actions .rename{background:#365d9b}.actions .repair{background:#6b582f}.actions .delete{background:#813943}.empty{border:1px dashed #3a465a;border-radius:12px;padding:18px;text-align:center;color:var(--muted);font-size:13px}.warning{color:#f1c77b}.footer{color:#8796ab;font-size:10px;line-height:1.5;text-align:center;padding:10px}
@media(min-width:560px){.profileList{grid-template-columns:1fr 1fr}}

/* V4 compact controls + real WebRTC video surface */
button{min-height:32px;padding:6px 9px;font-size:11px;border-radius:8px;line-height:1.15;white-space:normal}button[hidden]{display:none!important}
.wide{margin-top:5px}.field input,.field select{height:38px;font-size:13px;padding:0 9px}
.panel{padding:12px;margin:10px 0;border-radius:14px}h2{font-size:15px;margin-bottom:9px}
.head h1{font-size:22px}.hint{font-size:10px;line-height:1.4}
.row{gap:6px}.row button{min-height:31px;padding:6px 8px}
.actions{gap:5px;margin-top:8px}.actions button{min-height:30px;padding:6px 6px;font-size:10px;min-width:58px}
.screenTools{gap:5px}.screenTools button{min-width:68px;min-height:30px;padding:5px 7px;font-size:10px}
#phoneBox{width:100%;height:min(68vh,760px);min-height:330px;background:#05080e;border-radius:10px;overflow:hidden;display:flex;align-items:center;justify-content:center;position:relative}
#phoneBox video,#phoneBox canvas{display:block;max-width:100%;max-height:100%;object-fit:contain}
#phoneBox video{width:100%!important;height:100%!important;object-fit:contain}
.compactTools{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:5px;margin-top:8px}
.compactTools button{min-height:29px;padding:5px 3px;font-size:10px}
.keyboardPanel{border:1px solid var(--line);border-radius:11px;padding:9px;margin-top:8px;background:#101725}
.keyboardPanel textarea{width:100%;min-height:70px;resize:vertical;background:#0c1320;color:var(--text);border:1px solid #39465d;border-radius:8px;padding:9px;font:13px -apple-system,BlinkMacSystemFont,sans-serif}
.clipboardActions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:5px;margin-top:6px}
.streamSettings{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-top:8px}
.streamSettings label{font-size:10px;color:var(--muted)}.streamSettings select{width:100%;height:32px;margin-top:3px;background:#0f1624;color:#fff;border:1px solid #39465d;border-radius:8px;padding:0 6px;font-size:11px}
@media(max-width:390px){main{padding:12px 9px 30px}.panel{padding:10px}.compactTools button{font-size:9px}#phoneBox{min-height:280px}}


/* V6: compact single-view layout and a persistent thumb-friendly button dock */
main{padding-bottom:112px}
.viewPanel{display:none}
.viewPanel.active{display:block}
#quickNav{position:fixed;z-index:80;left:50%;bottom:calc(7px + env(safe-area-inset-bottom));transform:translateX(-50%);width:min(97vw,660px);display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:5px;padding:6px;background:rgba(13,19,31,.96);border:1px solid #35445b;border-radius:15px;box-shadow:0 8px 28px rgba(0,0,0,.48);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
#quickNav .navBtn{min-height:35px;padding:5px 3px;font-size:10px;border-radius:9px;background:#202c40;color:#cbd7e8;white-space:nowrap}
#quickNav .navBtn.active{background:#315f9f;color:#fff;box-shadow:inset 0 0 0 1px #75aaff}
.toolDrawer{margin-top:7px;border:1px solid #2b394e;border-radius:10px;background:#101725;overflow:hidden}
.toolDrawer>summary{list-style:none;cursor:pointer;padding:9px 10px;font-size:11px;font-weight:800;color:#cbd7e8}
.toolDrawer>summary::-webkit-details-marker{display:none}
.toolDrawer>summary:after{content:'＋';float:right;color:#91b9f5}
.toolDrawer[open]>summary:after{content:'−'}
.toolDrawer .streamSettings,.toolDrawer .keyboardPanel{margin:0;border:0;border-top:1px solid #2b394e;border-radius:0}
#phoneBox{height:min(60vh,680px);min-height:250px}
#profileSearch{width:100%;height:36px;margin:0 0 8px;padding:0 10px;border:1px solid #39465d;border-radius:9px;background:#0f1624;color:#fff;font-size:12px}
.profileList{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:5px;max-height:none;overflow:visible;padding-right:0}
.profileRow{grid-template-columns:minmax(0,1fr) 28px;gap:2px;padding:3px;min-width:0}
.profileLaunch{justify-content:center;min-height:39px;padding:5px 3px;font-size:10px}
.profileLaunch .profileName{text-align:center}
.profileLaunch .profileMeta{display:none}
.profileLaunch .profileState{display:none}
.profileActions>summary{width:26px;height:28px;font-size:15px}
.profileActionMenu{min-width:104px}
.profilePager{display:flex;align-items:center;justify-content:space-between;gap:7px;margin:8px 0}
.profilePager button{min-width:78px;min-height:30px;padding:5px 8px;font-size:10px}
.profilePager span{font-size:10px;color:#aebbd0;text-align:center;flex:1}
.profileRow{display:grid;grid-template-columns:minmax(0,1fr) 34px;gap:5px;align-items:stretch;border:1px solid #2a374c;border-radius:10px;background:#111a29;padding:4px}
.profileLaunch{display:flex;align-items:center;justify-content:space-between;gap:8px;text-align:left;min-width:0;min-height:34px;padding:6px 8px;background:transparent;color:#edf3ff;font-size:11px}
.profileLaunch.selected{background:#1c553f;color:#c3ffe3;box-shadow:inset 0 0 0 1px #43b98b}.profileLaunch .profileName{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:800}
.profileLaunch .profileMeta{flex:none;color:#91a4be;font-size:9px;font-weight:600}
.profileLaunch .profileState{flex:none;border-radius:20px;padding:3px 6px;font-size:9px;background:#173d32;color:#a3e9cd}
.profileLaunch .profileState.miss{background:#4a3820;color:#f1d29a}
.profileActions{position:relative;align-self:center}
.profileActions>summary{list-style:none;display:flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:8px;background:#26364d;color:#e6edf8;font-size:17px;cursor:pointer}
.profileActions>summary::-webkit-details-marker{display:none}
.profileActionMenu{position:absolute;right:0;top:34px;z-index:20;display:flex;flex-direction:column;gap:4px;min-width:112px;padding:6px;border:1px solid #3a4960;border-radius:10px;background:#111b2b;box-shadow:0 8px 22px rgba(0,0,0,.45)}
.profileActionMenu button{min-height:30px;text-align:left;padding:6px 8px;font-size:10px}
.profileActionMenu .delete{background:#813943}.profileActionMenu .reset{background:#785a27}
.profileCapacity{font-size:10px;color:#9fb0c7;margin:6px 0 0;line-height:1.4}
@media(max-width:390px){main{padding:9px 8px 104px}.head{padding-bottom:8px}.head h1{font-size:19px}#phoneBox{height:55vh;min-height:220px}.panel{padding:9px}.profileList{grid-template-columns:repeat(3,minmax(0,1fr))}#quickNav{width:calc(100vw - 14px)}}
@media(max-width:340px){.profileList{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-height:700px){#phoneBox{height:50vh;min-height:205px}}

/* Kurangi double-tap zoom pada kontrol dashboard */
html,body,button,a,input,select,textarea{touch-action:manipulation}
button{-webkit-tap-highlight-color:transparent}

/* V10: one-viewport layout without disabling the WebRTC player's touch/pointer handling */
html,body{width:100%;height:100%;height:100svh;height:100dvh;min-height:0;overflow:hidden;overscroll-behavior:none}
body{-webkit-text-size-adjust:100%}
main{height:calc(100svh - 58px - env(safe-area-inset-bottom));height:calc(100dvh - 58px - env(safe-area-inset-bottom));max-height:calc(100dvh - 58px - env(safe-area-inset-bottom));min-height:0;overflow:hidden;display:flex;flex-direction:column;padding:max(5px,env(safe-area-inset-top)) 8px 2px}
.head{flex:0 0 auto;padding:2px 3px 5px}.head h1{font-size:18px;margin:3px 0}.head p{display:none}.eyebrow{font-size:9px}
.viewPanel.active{display:flex;flex:1 1 auto;flex-direction:column;min-height:0;overflow:hidden;margin:4px 0 0;padding:9px;gap:5px}
.viewPanel>h2{flex:0 0 auto;margin:0 0 3px;font-size:14px}
.viewPanel .hint,.footer{display:none!important}
.viewPanel .status{flex:0 0 auto;min-height:30px;margin:3px 0 0;padding:6px 8px;font-size:10px;line-height:1.25;max-height:44px;overflow:hidden}
#phoneBox{flex:1 1 auto;height:auto!important;min-height:130px!important;max-height:none!important;margin:0;border-radius:9px}
#phoneBox video,#phoneBox canvas{max-width:100%;max-height:100%;object-fit:contain}
.viewPanel[data-view="screen"]>.row{flex:0 0 auto;margin-top:0!important;gap:5px}
.viewPanel[data-view="screen"]>.row button{min-height:31px}
.viewPanel[data-view="screen"]>.compactTools{flex:0 0 auto;margin-top:0;gap:4px}
.viewPanel[data-view="screen"]>.compactTools button{min-height:26px;padding:4px 2px;font-size:9px}
.viewPanel[data-view="screen"]>.toolDrawer{flex:0 0 auto;margin-top:0}
.viewPanel[data-view="screen"]>.toolDrawer>summary{padding:6px 8px;font-size:10px}
.viewPanel[data-view="screen"]>#previewStatus{max-height:34px}
.viewPanel[data-view="profiles"]>.row{flex:0 0 auto}
.viewPanel[data-view="profiles"]>.counts{flex:0 0 auto;gap:4px;margin:2px 0!important}
.viewPanel[data-view="profiles"]>.counts .pill{padding:4px 7px;font-size:9px}
#profileSearch{flex:0 0 auto;height:31px;margin:0;padding:0 8px;font-size:11px}
.profilePager{flex:0 0 auto;margin:1px 0}
.profileList{flex:0 0 auto;gap:4px}
.profileRow{min-height:31px;padding:2px;grid-template-columns:minmax(0,1fr) 26px;gap:2px}
.profileLaunch{min-height:27px;padding:4px 2px;font-size:9px}
.profileActions>summary{width:24px;height:24px;font-size:14px}
.profileActionMenu{min-width:118px}
.profileActionMenu button{min-height:28px;font-size:9px}
.viewPanel[data-view="profiles"]>#profileStatus{max-height:36px}
.viewPanel[data-view="add"] .field{margin:5px 0}
.viewPanel[data-view="add"] .field span{font-size:10px;margin-bottom:3px}
.viewPanel[data-view="add"] .field input{height:34px;font-size:12px}
#quickNav{bottom:calc(5px + env(safe-area-inset-bottom));padding:4px;gap:4px}
#quickNav .navBtn{min-height:34px;font-size:9px;padding:4px 2px}
/* Prevent page zoom; leave the remote video surface's pointer handling to the RTC SDK. */
html,body{touch-action:pan-x pan-y}
button,a,input,select,textarea,summary{touch-action:manipulation;-webkit-tap-highlight-color:transparent}
#phoneBox{touch-action:manipulation}
#phoneBox video,#phoneBox canvas{touch-action:manipulation;display:block}
/* V14: the VMOS SDK injects nested player wrappers. Give the host and every
   wrapper a measurable box; keep the video surface above its placeholder. */
#phoneBox{display:block!important;position:relative!important;width:100%!important;min-width:100%!important;max-width:100%!important;align-self:stretch!important;min-height:130px!important;overflow:hidden!important}
#phoneBox>.placeholder{position:absolute!important;inset:0!important;z-index:5;display:flex;align-items:center;justify-content:center;margin:0}
#phoneBox>div:not(.placeholder){position:absolute!important;inset:0!important;width:100%!important;height:100%!important;min-width:100%!important;min-height:100%!important;max-width:none!important;display:block!important;overflow:hidden!important}
#phoneBox video,#phoneBox canvas{position:absolute!important;inset:0!important;display:block!important;width:100%!important;height:100%!important;min-width:100%!important;min-height:100%!important;max-width:none!important;max-height:none!important;object-fit:contain!important;z-index:2;background:#000}
#phoneBox textarea.play-text-input{position:absolute!important;left:-10px!important;top:-10px!important;width:1px!important;height:1px!important;min-width:1px!important;min-height:1px!important;opacity:0!important;pointer-events:none!important}
input,textarea{user-select:text;-webkit-user-select:text}
@media(max-height:740px){.viewPanel.active{padding:7px;gap:3px}.head{padding-bottom:3px}#phoneBox{min-height:105px!important}.viewPanel[data-view="screen"]>.compactTools button{min-height:24px}.viewPanel .status{min-height:27px}}
@media(max-width:360px){.profileList{grid-template-columns:repeat(3,minmax(0,1fr))}.profileLaunch{font-size:8px}.viewPanel.active{padding:7px}}
/* V27: Live lebih besar + kolom ketik selalu terlihat. Tidak mengubah alur API,
   profil, atau WebRTC; panel Live yang dapat digulir saat keyboard iPhone terbuka. */
.viewPanel[data-view="screen"].active{
  display:flex!important;
  flex:1 1 auto!important;
  flex-direction:column!important;
  justify-content:flex-start!important;
  min-height:0!important;
  overflow-y:auto!important;
  overflow-x:hidden!important;
  -webkit-overflow-scrolling:touch;
  overscroll-behavior:contain;
  gap:7px!important;
  padding:10px!important;
}
.viewPanel[data-view="screen"]>#phoneBox{
  flex:0 0 auto!important;
  width:100%!important;
  height:clamp(300px,56dvh,620px)!important;
  min-height:300px!important;
  max-height:620px!important;
  margin:0!important;
}
.viewPanel[data-view="screen"]>.row,
.viewPanel[data-view="screen"]>.compactTools,
.viewPanel[data-view="screen"]>.toolDrawer,
.viewPanel[data-view="screen"]>.liveComposer,
.viewPanel[data-view="screen"]>#previewStatus{flex:0 0 auto!important}
.viewPanel[data-view="screen"]>.row{gap:6px!important}
.viewPanel[data-view="screen"]>.row button{min-height:36px!important;font-size:11px!important}
.viewPanel[data-view="screen"]>.compactTools{gap:5px!important;margin-top:0!important}
.viewPanel[data-view="screen"]>.compactTools button{min-height:32px!important;font-size:10px!important}
.viewPanel[data-view="screen"]>.toolDrawer{margin-top:0!important}
.viewPanel[data-view="screen"]>.toolDrawer>summary{padding:9px 10px!important;font-size:11px!important}
.liveComposer{display:block!important;flex:0 0 auto!important;padding:11px!important;margin:0!important;border:1px solid #34445d!important;border-radius:12px!important;background:#111a29!important}
.composerHeading{display:flex;flex-direction:column;gap:3px;margin:0 0 8px;color:#eaf1fc;font-size:12px}
.composerHeading span{color:#a8b7cb;font-size:10px;line-height:1.4}
.liveComposer .field span{font-size:12px!important;margin-bottom:6px!important}
.liveComposer textarea#remoteText{
  display:block!important;width:100%!important;min-height:112px!important;height:112px!important;
  max-height:30dvh!important;resize:vertical!important;padding:11px!important;
  border:1px solid #52627b!important;border-radius:10px!important;
  background:#080f1b!important;color:#fff!important;
  font:16px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif!important;
  line-height:1.45!important;opacity:1!important;pointer-events:auto!important;
  -webkit-user-select:text!important;user-select:text!important;
}
.liveComposer textarea#remoteText:focus{outline:2px solid #5b9cff!important;outline-offset:1px!important;border-color:#5b9cff!important}
.liveComposer .clipboardActions{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:6px!important;margin-top:8px!important}
.liveComposer .clipboardActions button{min-height:36px!important;padding:8px 6px!important;font-size:10px!important}
.liveComposer .clipboardActions button:first-child{grid-column:1/-1;min-height:42px!important;font-size:12px!important}
.viewPanel[data-view="screen"]>#previewStatus{max-height:none!important;min-height:34px!important;overflow:visible!important;font-size:11px!important}
@media(max-height:740px){
  .viewPanel[data-view="screen"]>#phoneBox{height:48dvh!important;min-height:250px!important;max-height:430px!important}
  .liveComposer textarea#remoteText{min-height:90px!important;height:90px!important}
}
@media(max-width:390px){
  .viewPanel[data-view="screen"].active{padding:8px!important;gap:6px!important}
  .viewPanel[data-view="screen"]>#phoneBox{height:52dvh!important;min-height:280px!important}
  .liveComposer{padding:9px!important}
  .liveComposer .clipboardActions button{font-size:9px!important}
}

/* V16: cegah menu Copy / Search with Google saat tombol disentuh lama di iOS.
   Kolom input tetap bisa dipilih, diketik, dan disalin. */
html,body,body *{ -webkit-user-select:none!important; user-select:none!important; -webkit-touch-callout:none!important; }
input,textarea,select,[contenteditable="true"]{ -webkit-user-select:text!important; user-select:text!important; -webkit-touch-callout:default!important; }
button,summary,a,.profileLaunch,.profileActions>summary{ -webkit-touch-callout:none!important; -webkit-user-select:none!important; user-select:none!important; }

/* V29: input sentuh langsung dipetakan ke area gambar video, bukan seluruh kotak player. */
#phoneBox{touch-action:none!important}
#phoneBox video,#phoneBox canvas{
  touch-action:none!important;
  object-fit:contain!important;
  object-position:center center!important;
  -webkit-user-select:none!important;
  user-select:none!important;
}
#phoneBox .placeholder{touch-action:pan-y!important}
#phoneBox>#liveTouchSurface{position:absolute!important;inset:auto!important;display:none!important;left:0!important;top:0!important;width:0!important;height:0!important;min-width:0!important;min-height:0!important;max-width:none!important;max-height:none!important;overflow:hidden!important;z-index:6!important;background:transparent!important;border:0!important;margin:0!important;padding:0!important;touch-action:none!important;pointer-events:auto!important;-webkit-user-select:none!important;user-select:none!important;}
/* V28: layar Live diperbesar lagi dan composer iPhone diletakkan tepat setelah kontrol Live.
   Panel tetap bisa digulir sehingga input tidak menutupi video dan tidak memutus sesi WebRTC. */
.viewPanel[data-view="screen"].active{
  display:flex!important;
  flex:1 1 auto!important;
  flex-direction:column!important;
  justify-content:flex-start!important;
  min-height:0!important;
  overflow-y:auto!important;
  overflow-x:hidden!important;
  -webkit-overflow-scrolling:touch;
  overscroll-behavior:contain;
  gap:8px!important;
  padding:10px!important;
}
.viewPanel[data-view="screen"]>#phoneBox{
  flex:0 0 auto!important;
  width:100%!important;
  height:clamp(380px,70svh,760px)!important;
  min-height:380px!important;
  max-height:760px!important;
  margin:0!important;
}
.viewPanel[data-view="screen"]>.row,
.viewPanel[data-view="screen"]>.compactTools,
.viewPanel[data-view="screen"]>.toolDrawer,
.viewPanel[data-view="screen"]>.liveComposer,
.viewPanel[data-view="screen"]>#previewStatus{flex:0 0 auto!important}
.viewPanel[data-view="screen"]>.row{gap:6px!important}
.viewPanel[data-view="screen"]>.row button{min-height:37px!important;font-size:11px!important}
.viewPanel[data-view="screen"]>.compactTools{gap:5px!important;margin-top:0!important}
.viewPanel[data-view="screen"]>.compactTools button{min-height:32px!important;font-size:10px!important}
.viewPanel[data-view="screen"]>.toolDrawer{margin-top:0!important}
.viewPanel[data-view="screen"]>.toolDrawer>summary{padding:9px 10px!important;font-size:11px!important}
.liveComposer{display:block!important;flex:0 0 auto!important;padding:11px!important;margin:0!important;border:1px solid #52627b!important;border-radius:12px!important;background:#111a29!important;scroll-margin-top:10px}
.composerHeading{display:flex;flex-direction:column;gap:3px;margin:0 0 8px;color:#eaf1fc;font-size:13px}
.composerHeading span{color:#b9c7da;font-size:11px;line-height:1.4}
.liveComposer .field span{font-size:12px!important;margin-bottom:6px!important}
.liveComposer textarea#remoteText{
  display:block!important;width:100%!important;min-height:116px!important;height:116px!important;
  max-height:32svh!important;resize:vertical!important;padding:11px!important;
  border:1px solid #64748b!important;border-radius:10px!important;
  background:#080f1b!important;color:#fff!important;
  font:16px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif!important;
  line-height:1.45!important;opacity:1!important;pointer-events:auto!important;
  -webkit-user-select:text!important;user-select:text!important;
}
.liveComposer textarea#remoteText:focus{outline:2px solid #5b9cff!important;outline-offset:1px!important;border-color:#5b9cff!important}
.liveComposer .clipboardActions{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:6px!important;margin-top:8px!important}
.liveComposer .clipboardActions button{min-height:38px!important;padding:8px 6px!important;font-size:10px!important}
.liveComposer .clipboardActions button:first-child{grid-column:1/-1;min-height:44px!important;font-size:12px!important}
.viewPanel[data-view="screen"]>#previewStatus{max-height:none!important;min-height:34px!important;overflow:visible!important;font-size:11px!important}
@media(max-height:740px){
  .viewPanel[data-view="screen"]>#phoneBox{height:clamp(340px,68svh,620px)!important;min-height:340px!important;max-height:620px!important}
  .liveComposer textarea#remoteText{min-height:100px!important;height:100px!important}
}
@media(max-width:390px){
  .viewPanel[data-view="screen"].active{padding:8px!important;gap:7px!important}
  .viewPanel[data-view="screen"]>#phoneBox{height:clamp(360px,70svh,700px)!important;min-height:360px!important}
  .liveComposer{padding:10px!important}
  .liveComposer .clipboardActions button{font-size:10px!important}
}

</style>
</head>
<body><script>
// iOS Safari/Chrome: suppress text-selection callout on dashboard controls only.
document.addEventListener('contextmenu',function(e){if(!e.target.closest('input,textarea,select,[contenteditable="true"]'))e.preventDefault();},{capture:true});
document.addEventListener('selectstart',function(e){if(!e.target.closest('input,textarea,select,[contenteditable="true"]'))e.preventDefault();},{capture:true});
</script><main>
<header class="head"><div class="eyebrow">VMOS Cloud · Dashboard</div><h1>WA Dashboard</h1><p>Kelola managed profile Android dan WhatsApp Business dalam satu cloud phone.</p></header>



<section class="panel viewPanel" data-view="screen">
<h2>Live Cloud Phone</h2>
<details class="toolDrawer" id="apiSettings">
 <summary>⚙ Koneksi VMOS (AK / SK / Pad Code)</summary>
 <label class="field"><span>Access Key ID (AK)</span><input id="ak" type="text" placeholder="Access Key ID" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
 <label class="field"><span>Secret Access Key (SK)</span><input id="sk" type="password" placeholder="Secret Access Key" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
 <label class="field"><span>Pad Code / Instance Code</span><input id="pad" type="text" placeholder="Kode instance VMOS Cloud" autocomplete="off" autocapitalize="characters" spellcheck="false"></label>
 <button class="wide green" id="testBtn" onclick="connectAndSync()">Simpan koneksi & muat daftar WA</button>
 <div id="connectionStatus" class="status">Masukkan AK, SK, dan Pad Code VMOS.</div>
 <p class="hint">Kredensial disimpan di penyimpanan lokal browser pada perangkat ini.</p>
</details>
<div id="phoneBox"><div class="placeholder" id="rtcPlaceholder">Live belum tersambung.<br>Tekan Hubungkan Live untuk memulai.</div></div>
<div class="row" style="margin-top:7px">
 <button id="rtcStart" onclick="startRtcStream()">▶ Hubungkan Live</button>
 <button id="rtcStop" class="secondary" onclick="stopRtcStream()" disabled>■ Putuskan</button>
 <button id="rtcPlay" class="amber" onclick="rtcStartPlay()" hidden>▶ Putar video</button>
</div>
<section class="keyboardPanel liveComposer" aria-label="Ketik dari iPhone">
 <div class="composerHeading"><strong>⌨ Ketik dari iPhone</strong><span>Sentuh kolom tujuan pada layar Live, lalu ketik di sini.</span></div>
 <label class="field" style="margin:0"><span>Teks</span><textarea id="remoteText" rows="3" enterkeyhint="done" placeholder="Tulis atau tempel teks..." autocapitalize="sentences" spellcheck="true"></textarea></label>
 <div class="clipboardActions">
  <button class="green" onclick="sendRemoteText()">Kirim teks ke kolom aktif</button>
  <button class="secondary" onclick="copyTextToPhoneClipboard()">Salin ke clipboard VMOS</button>
 </div>
</section>
<label class="liveQuality">Kualitas Live
 <select id="streamQuality" onchange="changeStreamQuality()"><option value="balanced" selected>Seimbang</option><option value="smooth">Mulus</option><option value="hd">HD</option><option value="max">Maksimal</option></select>
</label>
<select id="keyboardMode" hidden><option value="local" selected>Keyboard iPhone</option><option value="pad">Keyboard Android</option></select>
<div id="previewStatus" class="status">Live belum dimulai.</div>
</section>

<section class="panel viewPanel" data-view="add">
<h2>Tambah 5 WA sekaligus</h2>
<p class="hint">Buat lima managed profile secara berurutan dan pasang WhatsApp Business pada tiap profil. Contoh nama awal “WA 11” menghasilkan WA 11 sampai WA 15.</p>
<label class="field"><span>Nama awal (akhiran angka akan diteruskan)</span><input id="batchBaseName" type="text" maxlength="32" placeholder="Contoh: WA 11" autocomplete="off" oninput="updateBatchPreview()"></label>
<div id="batchPreview" class="status">Nama yang akan dibuat: isi nama awal di atas.</div>
<button class="wide green" id="createBtn" onclick="createFiveProfiles()">＋ Tambah 5 WA sekaligus</button>
<p class="profileCapacity" id="profileCapacity">Daftar profil belum dimuat.</p>
<div id="createStatus" class="status">Masukkan nama awal untuk membuat lima profil.</div>
</section>

<section class="panel viewPanel" data-view="profiles">
<div class="row" style="justify-content:space-between"><h2 style="margin:0">Pindah WA</h2><button class="secondary" id="syncBtn" onclick="syncProfiles()">↻ Muat ulang</button></div>
<p class="hint">Pilih profil WA untuk membuka WhatsApp pada profil Android tersebut.</p>
<div id="profileList" class="profileList"><div class="empty">Hubungkan VMOS dari menu Live untuk memuat daftar WA.</div></div>
<div id="profileStatus" class="status">Daftar WA belum dimuat.</div>
</section>
<div class="footer">VMOS Cloud · dashboard lokal</div>
</main>
<nav id="quickNav" aria-label="Menu utama">
<button class="navBtn" data-view="screen" onclick="showView('screen')">▣ Live</button>
<button class="navBtn" data-view="profiles" onclick="showView('profiles')">⇄ Pindah WA</button>
<button class="navBtn" data-view="add" onclick="showView('add')">＋ Tambah WA</button>
</nav>
<script>
let apiBusy=false, lastScreenSize={width:720,height:1280}, profileCache=[];

// iOS Safari may ignore viewport zoom settings; cancel browser zoom gestures explicitly.
['gesturestart','gesturechange','gestureend'].forEach(type=>document.addEventListener(type,e=>{if(e.cancelable)e.preventDefault();},{passive:false}));
document.addEventListener('dblclick',e=>{if(e.cancelable)e.preventDefault();},{passive:false});
let lastTouchEndAt=0;
document.addEventListener('touchend',e=>{const now=Date.now();if(now-lastTouchEndAt<320&&e.cancelable)e.preventDefault();lastTouchEndAt=now;},{passive:false});

const MAX_PROFILES=100;
let activeProfileId=null;try{const saved=Number(sessionStorage.getItem('vmos_active_profile_id'));if(Number.isInteger(saved)&&saved>=10)activeProfileId=saved;}catch(e){}
const CREDENTIALS_KEY='vmos_wa_manager_credentials_v1';
function creds(){return {access_key:document.getElementById('ak').value.trim(),secret_key:document.getElementById('sk').value.trim(),pad_code:document.getElementById('pad').value.trim()};}
function saveCredentials(c){try{localStorage.setItem(CREDENTIALS_KEY,JSON.stringify(c));}catch(e){showStatus('connectionStatus','Koneksi berhasil, tetapi Safari tidak mengizinkan penyimpanan kunci.','warn');}}
function loadCredentials(){try{const raw=localStorage.getItem(CREDENTIALS_KEY);if(!raw)return false;const c=JSON.parse(raw);if(!c||!c.access_key||!c.secret_key||!c.pad_code)return false;document.getElementById('ak').value=c.access_key;document.getElementById('sk').value=c.secret_key;document.getElementById('pad').value=c.pad_code;return true;}catch(e){return false;}}
function requireCreds(){const c=creds();if(!c.access_key||!c.secret_key||!c.pad_code)throw new Error('Isi AK, SK, dan Pad Code terlebih dahulu.');return c;}
async function postJSON(path,payload,timeoutMs=180000){const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),timeoutMs);try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),signal:controller.signal});let j;try{j=await r.json();}catch(e){throw new Error('Respons lokal tidak valid. Muat ulang dashboard.');}if(!r.ok||!j.ok)throw new Error(j.error||('HTTP '+r.status));return j;}catch(e){if(e.name==='AbortError')throw new Error('Permintaan '+path+' melewati batas '+Math.round(timeoutMs/1000)+' detik. Periksa server lokal dan coba lagi.');throw e;}finally{clearTimeout(timer);}}
function showStatus(id,msg,kind=''){const el=document.getElementById(id);el.textContent=msg;el.className='status '+kind;if(id==='previewStatus')window.rtcLastStage=String(msg).slice(0,700);}
function lockMain(locked){['testBtn','syncBtn','createBtn'].forEach(id=>{const el=document.getElementById(id);if(el)el.disabled=locked||(id==='createBtn'&&profileCache.length>=MAX_PROFILES);});}
function showView(view){document.querySelectorAll('.viewPanel').forEach(el=>el.classList.toggle('active',el.dataset.view===view));document.querySelectorAll('#quickNav .navBtn').forEach(el=>el.classList.toggle('active',el.dataset.view===view));try{sessionStorage.setItem('vmos_active_view',view);}catch(e){}if(view==='screen'){setTimeout(()=>{if(rtcWanted&&!rtcRefreshInProgress){if(rtcEngine){try{rtcEngine.resumeAllSubscribedStream(2);}catch(e){}rtcPrepareVideo();}else if(!rtcStarting)startRtcStream(false);}},180);}}
async function connectAndSync(){
 if(apiBusy)return;apiBusy=true;lockMain(true);
 try{
  const c=requireCreds();showStatus('connectionStatus','Menghubungkan ke VMOS dan memuat daftar WA...');
  const result=await postJSON('/api/users',c);saveCredentials(c);renderProfiles(result.profiles);
  showStatus('connectionStatus','Koneksi VMOS berhasil. Daftar WA sudah dimuat.','good');
  showStatus('profileStatus','Daftar WA diperbarui dari VMOS.','good');
  document.getElementById('apiSettings').open=false;
 }catch(e){showStatus('connectionStatus','Koneksi gagal: '+e.message,'bad');}
 finally{apiBusy=false;lockMain(false);}
}
async function syncProfiles(){
 if(apiBusy)return;apiBusy=true;lockMain(true);
 try{const result=await postJSON('/api/users',requireCreds());renderProfiles(result.profiles);showStatus('profileStatus',result.profiles.length+' profil WA ditemukan.','good');}
 catch(e){showStatus('profileStatus','Gagal memuat daftar WA: '+e.message,'bad');}
 finally{apiBusy=false;lockMain(false);}
}
function escapeHTML(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function renderProfiles(profiles){
 profileCache=Array.isArray(profiles)?profiles.slice():[];
 const capacity=document.getElementById('profileCapacity');
 if(capacity)capacity.textContent=profileCache.length+' profil WA terdeteksi.';
 const create=document.getElementById('createBtn');if(create)create.disabled=profileCache.length>=MAX_PROFILES;
 renderProfileButtons();
}

function waitMs(ms){return new Promise(resolve=>setTimeout(resolve,ms));}
function renderProfileButtons(){
 const list=document.getElementById('profileList');if(!list)return;
 if(!profileCache.length){list.innerHTML='<div class="empty">Belum ada profil WA. Buka menu Live, isi koneksi VMOS, lalu tekan Simpan koneksi & muat daftar WA.</div>';return;}
 list.innerHTML=profileCache.map(p=>`<button class="profileLaunch ${activeProfileId===p.id?'selected':''}" data-action="open" data-id="${p.id}"><span class="profileName">${escapeHTML(p.name)}</span><small>Android ID ${p.id}</small></button>`).join('');
}
document.getElementById('profileList').addEventListener('click',e=>{
 const b=e.target.closest('button[data-action="open"]');if(!b)return;openProfile(Number(b.dataset.id));
});
async function openProfile(id){if(apiBusy)return;const refreshAfter=rtcWanted||!!rtcEngine;let opened=false;apiBusy=true;lockMain(true);try{showStatus('profileStatus','Memeriksa profil dan membuka WhatsApp pada Android user '+id+'...');const r=await postJSON('/api/open',{...requireCreds(),user_id:id});if(!String(r.output||'').includes('WA_LAUNCH_OK:VERIFIED:USER:'+id))throw new Error(r.output||'Foreground WhatsApp pada profil tujuan belum terverifikasi.');activeProfileId=id;try{sessionStorage.setItem('vmos_active_profile_id',String(id));}catch(e){}if(Array.isArray(r.profiles))renderProfiles(r.profiles);else renderProfileButtons();opened=true;showStatus('profileStatus','WhatsApp aktif dan terverifikasi pada '+(profileCache.find(p=>p.id===id)?.name||('WA '+id))+' · Android user '+id+'.','good');}catch(e){showStatus('profileStatus','Gagal membuka WA '+id+': '+e.message,'bad');}finally{apiBusy=false;lockMain(false);}if(opened){if(refreshAfter){await refreshLiveDisplay(true);}else{showView('screen');showStatus('previewStatus','WA user '+id+' sudah dibuka. Tekan Hubungkan Live untuk melihat tampilan cloud phone.','warn');}}}
function batchNamesFromInput(value){
 const base=String(value||'').trim();if(!base)return [];
 const m=base.match(/^(.+?)\s+(\d+)$/);const prefix=m?m[1].trim():base;const start=m?Number(m[2]):1;
 if(!prefix||!Number.isSafeInteger(start)||start<0)return [];
 return Array.from({length:5},(_,i)=>prefix+' '+(start+i));
}
function updateBatchPreview(){
 const el=document.getElementById('batchPreview');if(!el)return;
 const names=batchNamesFromInput(document.getElementById('batchBaseName').value);
 if(!names.length){el.textContent='Nama yang akan dibuat: isi nama awal di atas.';return;}
 const invalid=names.find(n=>n.length<2||n.length>32||n.includes(':')||/[\x00-\x1f]/.test(n));
 el.textContent=invalid?'Nama terlalu panjang atau mengandung karakter yang tidak didukung.':('Akan dibuat 5 profil: '+names.join(' · '));
}
async function createFiveProfiles(){
 if(apiBusy)return;
 try{
  if(!profileCache.length){const initial=await postJSON('/api/users',requireCreds());renderProfiles(initial.profiles);}
 }catch(e){showStatus('createStatus','Hubungkan VMOS terlebih dahulu dari menu Live: '+e.message,'bad');return;}
 const base=document.getElementById('batchBaseName').value.trim();
 const names=batchNamesFromInput(base);
 if(!names.length){showStatus('createStatus','Isi nama awal terlebih dahulu.','warn');return;}
 if(names.some(n=>n.length<2||n.length>32||n.includes(':'))){showStatus('createStatus','Setiap nama harus 2–32 karakter dan tidak boleh mengandung titik dua (:).','warn');return;}
 if(profileCache.length+5>MAX_PROFILES){showStatus('createStatus','Sisa kapasitas dashboard kurang dari lima profil. Saat ini '+profileCache.length+'/'+MAX_PROFILES+'. Tidak ada profil yang dibuat.','warn');return;}
 const existing=new Set(profileCache.map(p=>String(p.name||'').toLocaleLowerCase()));
 const duplicate=names.find(n=>existing.has(n.toLocaleLowerCase()));
 if(duplicate){showStatus('createStatus','Nama '+duplicate+' sudah ada. Pilih nama awal lain. Tidak ada profil yang dibuat.','warn');return;}
 if(!confirm('Buat 5 managed profile dan pasang WhatsApp Business?\n\n'+names.join('\n')+'\n\nProses berjalan satu per satu. Jika VMOS mencapai batas, profil yang sudah berhasil tidak dibatalkan.'))return;
 apiBusy=true;lockMain(true);
 try{
  showStatus('createStatus','Memulai pembuatan 5 profil secara berurutan. Jangan jalankan perintah tambah lain sampai proses selesai.','warn');
  const r=await postJSON('/api/create-batch',{...requireCreds(),base_name:base,count:5},900000);
  if(Array.isArray(r.profiles))renderProfiles(r.profiles);
  const lines=(r.results||[]).map((item,i)=>(i+1)+'. '+item.name+' · Android ID '+item.user_id+' · WhatsApp '+(item.installed?'terpasang':'belum terpasang'));
  const summary='Selesai: '+r.created_count+'/5 profil berhasil dibuat.'+(r.partial?'\nProses berhenti sebelum lima profil selesai.':'')+'\n'+lines.join('\n')+(r.failure?'\n\nKendala: '+r.failure:'');
  showStatus('createStatus',summary,r.created_count===5&&r.results.every(x=>x.installed)?'good':(r.created_count>0?'warn':'bad'));
  if(r.created_count===5)document.getElementById('batchBaseName').value='';
  updateBatchPreview();
 }catch(e){
  showStatus('createStatus','Batch gagal: '+e.message+'\nMuat ulang daftar WA sebelum mencoba lagi agar profil yang mungkin sudah dibuat tidak terduplikasi.','bad');
  try{const list=await postJSON('/api/users',creds());renderProfiles(list.profiles);}catch(_){}
 }finally{apiBusy=false;lockMain(false);}
}
let rtcEngine=null,rtcStarting=false,rtcSdkPromise=null,cloudClipboardText='';
let rtcWanted=false,rtcReconnectTimer=null,rtcReconnectAttempts=0,rtcWakeLock=null,rtcConnectionState=null;
let rtcRefreshInProgress=false;
async function refreshLiveDisplay(autoAfterSwitch=false){
 const button=document.getElementById('rtcRefresh');
 if(rtcRefreshInProgress)return;
 if(rtcStarting){if(autoAfterSwitch)showView('screen');showStatus('previewStatus','Stream sedang memulai koneksi. Tunggu frame pertama sebelum refresh ulang.','warn');return;}
 const shouldRun=autoAfterSwitch?(rtcWanted||!!rtcEngine):true;
 if(!shouldRun){showStatus('previewStatus','Refresh dibatalkan karena Live tidak aktif.','warn');return;}
 rtcRefreshInProgress=true;if(button)button.disabled=true;
 try{
  if(rtcReconnectTimer){clearTimeout(rtcReconnectTimer);rtcReconnectTimer=null;}
  showView('screen');
  const old=rtcEngine;rtcEngine=null;
  if(old){try{await old.stop();}catch(e){rtcLogEvent('Stop sebelum refresh gagal',e?.message||String(e));}}
  document.getElementById('rtcPlaceholder').style.display='flex';
  await waitMs(450);
  if(!rtcWanted)rtcSetWanted(true);
  showStatus('previewStatus','Membuka ulang sesi Live untuk mengambil tampilan terbaru...','warn');
  await startRtcStream(false,true);
 }catch(e){showStatus('previewStatus','Refresh tampilan gagal: '+(e?.message||String(e)),'bad');}
 finally{rtcRefreshInProgress=false;if(button)button.disabled=false;}
}

const RTC_CLIENT_KEY='vmos_wa_rtc_client_id_v1';
let rtcLastEvents=[];
function rtcLogEvent(label,detail=''){
 const stamp=new Date().toLocaleTimeString();
 rtcLastEvents.push(stamp+' '+label+(detail?' · '+detail:''));
 if(rtcLastEvents.length>12)rtcLastEvents.shift();
}
function rtcFixVideoSurface(){
 const box=document.getElementById('phoneBox');if(!box)return;
 box.style.setProperty('display','block','important');
 box.style.setProperty('position','relative','important');
 box.style.setProperty('width','100%','important');
 box.style.setProperty('min-width','100%','important');
 box.style.setProperty('max-width','100%','important');
 box.style.setProperty('align-self','stretch','important');
 box.style.setProperty('overflow','hidden','important');
 const placeholder=document.getElementById('rtcPlaceholder');
 if(placeholder){placeholder.style.setProperty('position','absolute','important');placeholder.style.setProperty('inset','0','important');placeholder.style.zIndex='5';}
 box.querySelectorAll('video,canvas').forEach(media=>{
  let parent=media.parentElement;
  while(parent&&parent!==box){
   parent.style.setProperty('position','absolute','important');
   parent.style.setProperty('inset','0','important');
   parent.style.setProperty('width','100%','important');
   parent.style.setProperty('height','100%','important');
   parent.style.setProperty('min-width','100%','important');
   parent.style.setProperty('min-height','100%','important');
   parent.style.setProperty('display','block','important');
   parent.style.setProperty('overflow','hidden','important');
   parent=parent.parentElement;
  }
  media.style.setProperty('position','absolute','important');
  media.style.setProperty('inset','0','important');
  media.style.setProperty('width','100%','important');
  media.style.setProperty('height','100%','important');
  media.style.setProperty('min-width','100%','important');
  media.style.setProperty('min-height','100%','important');
  media.style.setProperty('max-width','none','important');
  media.style.setProperty('max-height','none','important');
  media.style.setProperty('object-fit','contain','important');
  media.style.setProperty('z-index','2','important');
 });
 const input=box.querySelector('textarea.play-text-input');
 if(input){input.style.setProperty('position','absolute','important');input.style.setProperty('width','1px','important');input.style.setProperty('height','1px','important');input.style.setProperty('opacity','0','important');input.style.setProperty('pointer-events','none','important');}
}
function rtcPrepareVideo(){
 const box=document.getElementById('phoneBox');if(!box)return;
 rtcFixVideoSurface();
 box.querySelectorAll('video').forEach(video=>{
  video.setAttribute('autoplay','');video.setAttribute('playsinline','');video.setAttribute('webkit-playsinline','');
  video.autoplay=true;video.playsInline=true;video.muted=true;
  const result=video.play();
  if(result&&typeof result.catch==='function')result.catch(err=>{
   document.getElementById('rtcPlay').hidden=false;
   rtcLogEvent('Autoplay video gagal',err?.name||err?.message||String(err));
  });
 });
}
const rtcPhoneBox=document.getElementById('phoneBox');
const rtcVideoObserver=new MutationObserver(()=>{rtcFixVideoSurface();rtcPrepareVideo();requestAnimationFrame(rtcSyncTouchSurface);});
if(rtcPhoneBox)rtcVideoObserver.observe(rtcPhoneBox,{childList:true,subtree:true});
if(rtcPhoneBox&&'ResizeObserver' in window){const rtcBoxResizeObserver=new ResizeObserver(()=>{rtcFixVideoSurface();requestAnimationFrame(rtcSyncTouchSurface);});rtcBoxResizeObserver.observe(rtcPhoneBox);}
window.addEventListener('resize',()=>setTimeout(()=>{rtcFixVideoSurface();rtcSyncTouchSurface();},80));
window.addEventListener('orientationchange',()=>setTimeout(rtcSyncTouchSurface,180));

/* V30 live touch mapping:
   - A transparent hit-area is placed only over the illuminated phone display.
   - The active area is calculated from the rendered video aspect and the
     cloud-phone resolution; black side/top bars are never touch targets.
   - SDK coordinates are CSS-pixel coordinates relative to that visible area,
     with width/height set to the visible area's dimensions as documented. */
const RTC_TOUCH_SCREEN_ASPECT=397/863; // Area layar aktif terukur dari screenshot pengguna.
let rtcLivePointer=null;
let rtcTouchSurface=null;
let rtcTouchLast={x:null,y:null,width:0,height:0,remoteX:null,remoteY:null,remoteWidth:0,remoteHeight:0,mode:'none',count:0};

function rtcEnsureTouchSurface(){
 if(!rtcPhoneBox)return null;
 if(rtcTouchSurface&&rtcTouchSurface.isConnected)return rtcTouchSurface;
 rtcTouchSurface=document.getElementById('liveTouchSurface');
 if(!rtcTouchSurface){
  rtcTouchSurface=document.createElement('div');
  rtcTouchSurface.id='liveTouchSurface';
  rtcTouchSurface.setAttribute('aria-label','Area sentuh layar aktif cloud phone');
  rtcTouchSurface.setAttribute('role','presentation');
  rtcPhoneBox.appendChild(rtcTouchSurface);
 }
 [['position','absolute'],['display','none'],['inset','auto'],['left','0px'],['top','0px'],['width','0px'],['height','0px'],['min-width','0px'],['min-height','0px'],['max-width','none'],['max-height','none'],['overflow','hidden'],['z-index','6'],['background','transparent'],['touch-action','none'],['pointer-events','auto'],['margin','0'],['padding','0'],['border','0']].forEach(([key,value])=>rtcTouchSurface.style.setProperty(key,value,'important'));
 rtcTouchSurface.addEventListener('pointerdown',rtcHandleLivePointerDown,{capture:true,passive:false});
 rtcTouchSurface.addEventListener('pointermove',rtcHandleLivePointerMove,{capture:true,passive:false});
 rtcTouchSurface.addEventListener('pointerup',event=>rtcFinishLivePointer(event,false),{capture:true,passive:false});
 rtcTouchSurface.addEventListener('pointercancel',event=>rtcFinishLivePointer(event,true),{capture:true,passive:false});
 rtcTouchSurface.addEventListener('lostpointercapture',event=>{if(rtcLivePointer&&rtcLivePointer.id===event.pointerId)rtcFinishLivePointer(event,true);},{capture:true,passive:false});
 return rtcTouchSurface;
}

function rtcFitRect(container,aspect){
 if(!container||!(container.width>1&&container.height>1&&aspect>0))return null;
 let width=container.width,height=container.height;
 if(width/height>aspect)width=height*aspect;else height=width/aspect;
 return {left:container.left+(container.width-width)/2,top:container.top+(container.height-height)/2,width,height,right:container.left+(container.width+width)/2,bottom:container.top+(container.height+height)/2};
}

function rtcGetLiveMediaMetrics(){
 const box=document.getElementById('phoneBox');
 if(!box)return null;
 const candidates=[...box.querySelectorAll('video,canvas')].filter(el=>{
  const r=el.getBoundingClientRect(),cs=getComputedStyle(el);
  if(r.width<2||r.height<2||cs.display==='none'||cs.visibility==='hidden'||Number(cs.opacity)===0)return false;
  if(el.tagName==='VIDEO')return Number(el.videoWidth)>0&&Number(el.videoHeight)>0&&el.readyState>=2;
  return Number(el.width)>0&&Number(el.height)>0;
 });
 if(!candidates.length)return null;
 // Select the media element actually visible at the center of the phone surface.
 const boxRect=box.getBoundingClientRect();
 const stack=document.elementsFromPoint(boxRect.left+boxRect.width/2,boxRect.top+boxRect.height/2);
 const media=stack.find(node=>candidates.includes(node))||candidates.find(el=>el.tagName==='VIDEO')||candidates[0];
 const rect=media.getBoundingClientRect();
 const frameWidth=Number(media.tagName==='VIDEO'?media.videoWidth:media.width);
 const frameHeight=Number(media.tagName==='VIDEO'?media.videoHeight:media.height);
 const remoteWidth=Math.round(Number(lastScreenSize.width)||frameWidth);
 const remoteHeight=Math.round(Number(lastScreenSize.height)||frameHeight);
 if(!(frameWidth>0&&frameHeight>0&&remoteWidth>0&&remoteHeight>0&&rect.width>1&&rect.height>1))return null;
 // First remove CSS object-fit:contain letterboxing around the video frame.
 const frameRect=rtcFitRect({left:rect.left,top:rect.top,width:rect.width,height:rect.height},frameWidth/frameHeight);
 if(!frameRect)return null;
 // Then fit the illuminated phone display inside the decoded frame. The
 // portrait ratio is calibrated from the supplied screenshot (397×863),
 // not from the wider player box or black side bars. Rotate the ratio if the
 // cloud phone reports landscape dimensions.
 const activeAspect=remoteWidth>remoteHeight?(1/RTC_TOUCH_SCREEN_ASPECT):RTC_TOUCH_SCREEN_ASPECT;
 const activeRect=rtcFitRect(frameRect,activeAspect);
 if(!activeRect||activeRect.width<20||activeRect.height<40)return null;
 return {media,rect,frameWidth,frameHeight,frameRect,activeRect,remoteWidth,remoteHeight,
  left:activeRect.left,top:activeRect.top,right:activeRect.right,bottom:activeRect.bottom,
  activeWidth:activeRect.width,activeHeight:activeRect.height};
}

function rtcSyncTouchSurface(){
 const surface=rtcEnsureTouchSurface();
 if(!surface)return;
 const m=rtcGetLiveMediaMetrics();
 if(!m){surface.style.setProperty('display','none','important');return;}
 const boxRect=rtcPhoneBox.getBoundingClientRect();
 surface.style.setProperty('left',(m.activeRect.left-boxRect.left)+'px','important');
 surface.style.setProperty('top',(m.activeRect.top-boxRect.top)+'px','important');
 surface.style.setProperty('width',m.activeRect.width+'px','important');
 surface.style.setProperty('height',m.activeRect.height+'px','important');
 surface.style.setProperty('min-width','0px','important');
 surface.style.setProperty('min-height','0px','important');
 surface.style.setProperty('inset','auto','important');
 surface.style.setProperty('display','block','important');
 surface.dataset.remoteSize=m.remoteWidth+'x'+m.remoteHeight;
}

function rtcMapLivePoint(clientX,clientY,allowOutside=false){
 const m=rtcGetLiveMediaMetrics();
 if(!m)return null;
 // A gesture must begin inside the illuminated rectangle. Pointer capture then
 // allows a swipe to leave the rectangle without losing its final UP event.
 if(!allowOutside&&(clientX<m.left||clientX>m.right||clientY<m.top||clientY>m.bottom))return null;
 const x=Math.max(0,Math.min(m.activeWidth,clientX-m.left));
 const y=Math.max(0,Math.min(m.activeHeight,clientY-m.top));
 const remoteX=Math.max(0,Math.min(m.remoteWidth-1,Math.round(x/m.activeWidth*m.remoteWidth)));
 const remoteY=Math.max(0,Math.min(m.remoteHeight-1,Math.round(y/m.activeHeight*m.remoteHeight)));
 // Convert active-screen coordinates to the SDK video-container coordinate space.
 // The black side bars are excluded from the hit surface but retained as offsets
 // in the SDK coordinate system so a tap lands on the illuminated phone pixels.
 const sdkX=(m.activeRect.left-m.frameRect.left)+x;
 const sdkY=(m.activeRect.top-m.frameRect.top)+y;
 return {x,y,width:m.activeWidth,height:m.activeHeight,remoteX,remoteY,remoteWidth:m.remoteWidth,remoteHeight:m.remoteHeight,
  sdkX,sdkY,sdkWidth:m.frameRect.width,sdkHeight:m.frameRect.height};
}

function rtcDispatchPointer(action,point){
 if(!rtcEngine||typeof rtcEngine.triggerPointerEvent!=='function')return false;
 const options={x:Number(point.sdkX??point.x),y:Number(point.sdkY??point.y),
  width:Number(point.sdkWidth??point.width),height:Number(point.sdkHeight??point.height)};
 rtcEngine.triggerPointerEvent(Number(action),options);
 return true;
}

function rtcStopNativePointerEvent(event){
 if(event.cancelable)event.preventDefault();
 event.stopImmediatePropagation();
}

function rtcHandleLivePointerDown(event){
 if(!rtcEngine||rtcLivePointer)return;
 if(event.pointerType==='mouse'&&event.button!==0)return;
 const point=rtcMapLivePoint(event.clientX,event.clientY);
 if(!point)return;
 rtcStopNativePointerEvent(event);
 rtcLivePointer={id:event.pointerId,mode:'pointer',last:point,lastSentAt:0,moved:false};
 try{rtcTouchSurface.setPointerCapture(event.pointerId);}catch(_){}
 try{
  if(!rtcDispatchPointer(0,point)){
   rtcLivePointer.mode=typeof rtcEngine.triggerClickEvent==='function'?'click-fallback':'unavailable';
  }
 }catch(error){
  rtcLivePointer.mode=typeof rtcEngine.triggerClickEvent==='function'?'click-fallback':'failed';
  rtcLogEvent('Touch down gagal',error?.message||String(error));
 }
}

function rtcHandleLivePointerMove(event){
 const state=rtcLivePointer;
 if(!state||state.id!==event.pointerId)return;
 rtcStopNativePointerEvent(event);
 const point=rtcMapLivePoint(event.clientX,event.clientY,true);
 if(!point)return;
 const now=performance.now();
 const dx=point.x-state.last.x,dy=point.y-state.last.y;
 if(Math.abs(dx)+Math.abs(dy)<2||now-state.lastSentAt<20)return;
 state.last=point;state.lastSentAt=now;state.moved=true;
 if(state.mode==='pointer'){
  try{rtcDispatchPointer(2,point);}
  catch(error){state.mode='failed';rtcLogEvent('Touch move gagal',error?.message||String(error));}
 }
}

function rtcFinishLivePointer(event,cancelled=false){
 const state=rtcLivePointer;
 if(!state||state.id!==event.pointerId)return;
 rtcStopNativePointerEvent(event);
 const point=rtcMapLivePoint(event.clientX,event.clientY,true)||state.last;
 try{
  if(state.mode==='pointer'){
   rtcDispatchPointer(1,point);
  }else if(state.mode==='click-fallback'&&!cancelled){
   rtcEngine.triggerClickEvent({x:point.x,y:point.y,width:point.width,height:point.height});
  }else if(state.mode==='unavailable'){
   showStatus('previewStatus','SDK Live tidak menyediakan fungsi sentuh pada sesi ini. Periksa versi SDK melalui Diagnostik.','warn');
  }
  if(state.mode==='pointer'||state.mode==='click-fallback'){
   rtcTouchLast={x:Math.round(point.x),y:Math.round(point.y),width:Math.round(point.width),height:Math.round(point.height),remoteX:point.remoteX,remoteY:point.remoteY,remoteWidth:point.remoteWidth,remoteHeight:point.remoteHeight,mode:state.mode,count:rtcTouchLast.count+1};
   rtcLogEvent('Sentuhan Live',`layar=${point.remoteX},${point.remoteY}/${point.remoteWidth}x${point.remoteHeight} · area=${point.width.toFixed(1)}x${point.height.toFixed(1)} CSS px · ${state.mode}${state.moved?' · geser':''}`);
  }
 }catch(error){
  rtcLogEvent('Sentuhan Live gagal',error?.message||String(error));
  showStatus('previewStatus','Sentuhan tidak terkirim: '+(error?.message||String(error)),'bad');
 }finally{
  rtcLivePointer=null;
  try{if(rtcTouchSurface.hasPointerCapture(event.pointerId))rtcTouchSurface.releasePointerCapture(event.pointerId);}catch(_){}
 }
}

if(rtcPhoneBox){rtcEnsureTouchSurface();requestAnimationFrame(rtcSyncTouchSurface);}

const RTC_AUTO_START_KEY='vmos_wa_live_auto_start_v1';
function rtcClientId(){try{let v=localStorage.getItem(RTC_CLIENT_KEY);if(!v){v=(crypto.randomUUID?crypto.randomUUID():('pyto-'+Date.now()+'-'+Math.random().toString(36).slice(2)));localStorage.setItem(RTC_CLIENT_KEY,v);}return v;}catch(e){return 'pyto-'+Date.now();}}
function rtcSetWanted(value){rtcWanted=!!value;try{if(rtcWanted)localStorage.setItem(RTC_AUTO_START_KEY,'1');else localStorage.removeItem(RTC_AUTO_START_KEY);}catch(e){}}
function rtcWantOnLoad(){try{return localStorage.getItem(RTC_AUTO_START_KEY)==='1';}catch(e){return false;}}
async function rtcAcquireWakeLock(){if(!rtcWanted||document.visibilityState==='hidden'||!('wakeLock' in navigator))return;try{if(!rtcWakeLock||rtcWakeLock.released){rtcWakeLock=await navigator.wakeLock.request('screen');rtcWakeLock.addEventListener('release',()=>{rtcWakeLock=null;});}}catch(e){/* Wake Lock is optional; browser policy may reject it. */}}
async function rtcReleaseWakeLock(){if(rtcWakeLock){const lock=rtcWakeLock;rtcWakeLock=null;try{await lock.release();}catch(e){}}}
function rtcScheduleReconnect(reason,delayMs=null){
 if(!rtcWanted||rtcReconnectTimer)return;
 rtcReconnectAttempts++;
 const delay=delayMs===null?Math.min(30000,2000*Math.pow(2,Math.min(rtcReconnectAttempts-1,4))):delayMs;
 showStatus('previewStatus',(reason||'Live terputus')+' · mencoba sambung ulang otomatis dalam '+Math.ceil(delay/1000)+' detik (percobaan '+rtcReconnectAttempts+').','warn');
 rtcReconnectTimer=setTimeout(async()=>{
  rtcReconnectTimer=null;
  if(!rtcWanted)return;
  if(rtcStarting){rtcScheduleReconnect('Menunggu proses koneksi sebelumnya selesai',1500);return;}
  const old=rtcEngine;rtcEngine=null;
  if(old){try{await old.stop();}catch(e){}}
  if(!rtcWanted)return;
  startRtcStream(false);
 },delay);
}
async function loadRtcSdk(){if(!rtcSdkPromise){rtcSdkPromise=import('https://cdn.jsdelivr.net/npm/armcloud-rtc@1.7.0/+esm').then(m=>{if(!m.ArmcloudEngine)throw new Error('Ekspor ArmcloudEngine tidak ditemukan dari jsDelivr.');return m.ArmcloudEngine;}).catch(async first=>{try{const m=await import('https://esm.sh/armcloud-rtc@1.7.0?bundle');if(!m.ArmcloudEngine)throw first;return m.ArmcloudEngine;}catch(e){throw new Error('SDK VMOS H5 1.7.0 gagal dimuat melalui kedua CDN. jsDelivr: '+(first.message||first)+'; esm.sh: '+(e.message||e));}});}return rtcSdkPromise;}
function streamPreset(){const v=document.getElementById('streamQuality').value;return ({balanced:{resolution:12,frameRate:3,bitrate:3,label:'540×960 · 30 FPS · 2 Mbps'},smooth:{resolution:9,frameRate:4,bitrate:15,label:'288×512 · 60 FPS · 600 kbps'},hd:{resolution:12,frameRate:3,bitrate:5,label:'540×960 · 30 FPS · 3 Mbps'},max:{resolution:15,frameRate:4,bitrate:8,label:'720×1280 · 60 FPS · 5 Mbps'}})[v]||{resolution:12,frameRate:3,bitrate:3,label:'540×960 · 30 FPS · 2 Mbps'};}
async function startRtcStream(manualStart=true){
 if(manualStart)rtcSetWanted(true);
 if(rtcEngine||rtcStarting||!rtcWanted)return;
 if(rtcReconnectTimer){clearTimeout(rtcReconnectTimer);rtcReconnectTimer=null;}
 rtcStarting=true;rtcConnectionState=null;
 const startBtn=document.getElementById('rtcStart'), stopBtn=document.getElementById('rtcStop'), playBtn=document.getElementById('rtcPlay');
 startBtn.disabled=true;stopBtn.disabled=true;playBtn.hidden=true;
 let engine=null,settled=false,connectTimer=null,resolveConnect,rejectConnect;
 const firstFrame=new Promise((resolve,reject)=>{resolveConnect=resolve;rejectConnect=reject;});
 const fail=(message)=>{if(settled)return;settled=true;if(connectTimer)clearTimeout(connectTimer);rejectConnect(new Error(message));};
 const success=(message)=>{if(settled)return;settled=true;if(connectTimer)clearTimeout(connectTimer);resolveConnect(message);};
 try{
  const c=requireCreds();
  rtcLogEvent('Permintaan token dimulai','server lokal → VMOS STS API; batas tunggu 20 detik');
  showStatus('previewStatus','1/4 · Meminta token WebRTC dari VMOS (maks. 20 detik)...','warn');
  const tokenResult=await postJSON('/api/rtc-token',c,30000);
  if(!rtcWanted)throw new Error('Koneksi dibatalkan.');
  if(!tokenResult.token)throw new Error('Server lokal merespons, tetapi token WebRTC kosong.');
  rtcLogEvent('Token diterima','VMOS STS API berhasil; nilai token tidak dicatat');
  showStatus('previewStatus','2/4 · Token diterima. Memuat VMOS H5 SDK 1.7.0...','good');
  rtcLogEvent('Memuat SDK','1.7.0');
  const ArmcloudEngine=await loadRtcSdk();
  if(typeof ArmcloudEngine.isSupported!=='function')throw new Error('SDK dimuat, tetapi fungsi pemeriksaan WebRTC tidak ditemukan.');
  rtcLogEvent('SDK class tersedia','static version='+(ArmcloudEngine.version||'not exposed'));window.rtcSdkClassLoaded=true;
  showStatus('previewStatus','3/4 · Memeriksa dukungan WebRTC Safari...');
  const supported=await ArmcloudEngine.isSupported();
  if(!supported)throw new Error('Safari di perangkat ini tidak melaporkan dukungan WebRTC. Buka dashboard langsung di Safari.');
  const q=streamPreset();
  const params={
   baseUrl:'https://openapi-hk.armcloud.net',token:tokenResult.token,
   retryCount:10,retryTime:2000,enableMicrophone:false,enableCamera:false,
   deviceInfo:{padCode:c.pad_code,userId:rtcClientId(),autoRecoveryTime:0,mediaType:2,rotateType:0,keyboard:document.getElementById('keyboardMode').value,saveCloudClipboard:true,allowLocalIMEInCloud:true,disableLocalIME:false,videoStream:{resolution:q.resolution,frameRate:q.frameRate,bitrate:q.bitrate}},
   viewId:'phoneBox',
   callbacks:{
    onInit:async({code,msg,streamType}={})=>{
     rtcLogEvent('onInit','code='+code+', streamType='+(streamType??'n/a')+', '+(msg||''));
     showStatus('previewStatus','SDK init: code '+code+' · '+(msg||'menyiapkan sesi WebRTC'));
     if(Number(code)!==0){fail('Inisialisasi SDK gagal ('+code+'): '+(msg||'Tidak ada pesan dari SDK.'));return;}
     try{if(!engine){setTimeout(()=>{if(engine&&!settled&&rtcWanted){Promise.resolve(engine.start(false,[])).catch(e=>fail('Gagal bergabung ke room: '+(e.message||e)));}},0);return;}await engine.start(false,[]);showStatus('previewStatus','4/4 · SDK berhasil diinisialisasi. Menunggu frame video pertama...');}
     catch(e){fail('Gagal bergabung ke room WebRTC: '+(e.message||e));}
    },
    onConnectSuccess:()=>{rtcLogEvent('onConnectSuccess');showStatus('previewStatus','Room WebRTC tersambung. Menunggu frame video pertama...','warn');},
    onConnectFail:({code,msg}={})=>{rtcLogEvent('onConnectFail','code='+(code??'?')+', '+(msg||''));fail('VMOS gagal menyambungkan stream ('+(code??'?')+'): '+(msg||'Tidak ada detail.'));},
    onConnectionStateChanged:e=>{
     const state=Number(e?.state);rtcConnectionState=state;
     const labels={0:'Menyiapkan koneksi WebRTC...',1:'Koneksi terputus. SDK sedang mencoba menyambungkan ulang...',2:'Menghubungkan live pertama kali...',3:'Live tersambung.',4:'Jaringan terputus. SDK sedang reconnect...',5:'Live berhasil tersambung kembali.',6:'Koneksi belum pulih. SDK tetap mencoba reconnect otomatis...'};
     if(state===3||state===5){rtcReconnectAttempts=0;rtcAcquireWakeLock();rtcLogEvent('Connection state',String(state));try{rtcEngine?.resumeAllSubscribedStream?.(2);}catch(e){rtcLogEvent('resume stream gagal',e?.message||String(e));}}
     if(labels[state])showStatus('previewStatus',labels[state]+((state===3||state===5)?' Menunggu frame video pertama.':''),(state===3||state===5)?'warn':((state===1||state===4||state===6)?'warn':''));
    },
    onProgress:({code,msg}={})=>{rtcLogEvent('onProgress','code='+(code??'?')+', '+(msg||''));if(Number(code)===103||Number(code)===202||Number(code)===204||Number(code)===206||Number(code)===304||Number(code)===308)showStatus('previewStatus','Tahap WebRTC bermasalah: '+code+' · '+(msg||'lihat Diagnostik'),'warn');},
    onSocketCallback:({code}={})=>{rtcLogEvent('onSocketCallback','code='+(code??'?'));if(Number(code)===0)showStatus('previewStatus','Kanal kontrol tersambung.','good');else if(Number(code)===1||Number(code)===-1)showStatus('previewStatus','Kanal kontrol terputus. SDK memproses pemulihan koneksi...','warn');},
    onAutoplayFailed:event=>{playBtn.hidden=false;rtcLogEvent('onAutoplayFailed','kind='+(event?.kind||'n/a')+', streamIndex='+(event?.streamIndex??'n/a'));showStatus('previewStatus','Safari menahan autoplay video. Ketuk “Putar video” untuk melanjutkan.','warn');},
    onErrorMessage:event=>{
     const detail=String(event?.message||event?.msg||event?.code||JSON.stringify(event||{}));
     rtcLogEvent('onErrorMessage',detail);
     showStatus('previewStatus','SDK melaporkan gangguan: '+detail,'warn');
     if(/TOKEN_EXPIRED|RTM_TOKEN_ERROR|RECONNECT_FAILED|INVALID_TOKEN/i.test(detail)){rtcScheduleReconnect('Sesi/token WebRTC perlu diperbarui');fail('Sesi WebRTC harus dibuat ulang: '+detail);}
    },
    onAutoRecoveryTime:()=>rtcScheduleReconnect('VMOS mengakhiri sesi karena batas idle; dashboard akan masuk ulang otomatis',1000),
    onNetworkQuality:(up,down)=>rtcLogEvent('onNetworkQuality','up='+up+', down='+down),
    onChangeResolution:event=>{const size=event?.to||event;if(Number(size?.width)>0&&Number(size?.height)>0)lastScreenSize={width:Number(size.width),height:Number(size.height)};rtcLogEvent('onChangeResolution',JSON.stringify(event||{}));requestAnimationFrame(rtcSyncTouchSurface);},
    onRenderedFirstFrame:event=>{if(Number(event?.width)>0&&Number(event?.height)>0)lastScreenSize={width:Number(event.width),height:Number(event.height)};rtcLogEvent('onRenderedFirstFrame',JSON.stringify(event||{}));document.getElementById('rtcPlaceholder').style.display='none';requestAnimationFrame(()=>{rtcFixVideoSurface();rtcPrepareVideo();requestAnimationFrame(()=>{rtcFixVideoSurface();rtcSyncTouchSurface();});});rtcReconnectAttempts=0;success('Frame pertama diterima · '+(event?.width||'?')+'x'+(event?.height||'?')+' · '+q.label);rtcAcquireWakeLock();},
    onOutputClipper:message=>{cloudClipboardText=String(message?.content??message??'');const draft=document.getElementById('remoteText');if(draft&&document.activeElement!==draft&&!draft.value.trim())draft.value=cloudClipboardText;showStatus('previewStatus','Teks diterima dari clipboard cloud phone. Draft yang sedang diketik tidak ditimpa.','good');},
    onRunInformation:info=>{if(info)document.getElementById('previewStatus').dataset.network=JSON.stringify(info);}
   }
  };
  showStatus('previewStatus','SDK 1.7.0 dimuat. Membuat sesi...');
  engine=new ArmcloudEngine(params);
  rtcLogEvent('Engine dibuat','version='+(engine.version||'not exposed'));rtcEngine=engine;setTimeout(()=>{rtcFixVideoSurface();rtcPrepareVideo();},250);setTimeout(rtcFixVideoSurface,1200);
  connectTimer=setTimeout(()=>fail('Timeout 45 detik: koneksi belum menghasilkan frame video pertama. Tekan Diagnostik untuk melihat status track/video. Reconnect otomatis akan dicoba.'),45000);
  stopBtn.disabled=false;
  const result=await firstFrame;
  showStatus('previewStatus',result,'good');startBtn.disabled=true;stopBtn.disabled=false;rtcReconnectAttempts=0;rtcAcquireWakeLock();
 }catch(e){
  if(engine){try{await engine.stop();}catch(_){}}
  if(rtcEngine===engine)rtcEngine=null;
  startBtn.disabled=false;stopBtn.disabled=true;
  document.getElementById('rtcPlaceholder').style.display='block';
  const message=e.message||String(e);
  window.rtcLastError=message;
  rtcLogEvent('Kegagalan koneksi',message);
  if(rtcWanted&&message!=='Koneksi dibatalkan.'){
   showStatus('previewStatus','Live belum tersedia: '+message+' · mencoba ulang otomatis.','warn');
   const permanent=/Isi AK, SK|wajib diisi|Safari di perangkat ini tidak melaporkan dukungan|VMOS API HTTP|VMOS menolak permintaan|whitelist|Signature tidak cocok|Access Key ID tidak dikenali|Timestamp tidak valid|tidak merespons dalam 20 detik|token WebRTC tidak ada/i.test(message);
   if(permanent){rtcSetWanted(false);showStatus('previewStatus','Live belum bisa dimulai: '+message,'bad');}
   else rtcScheduleReconnect('Koneksi awal gagal: '+message);
  }
 }finally{rtcStarting=false;}
}
async function rtcStartPlay(){if(!rtcEngine){showStatus('previewStatus','Sesi live belum terbentuk. Tekan Hubungkan Live.','warn');return;}try{try{rtcEngine.resumeAllSubscribedStream(2);}catch(_){}await rtcEngine.startPlay();rtcPrepareVideo();const videos=[...document.querySelectorAll('#phoneBox video')];for(const video of videos){try{await video.play();}catch(e){rtcLogEvent('video.play gagal',e?.name||e?.message||String(e));}}document.getElementById('rtcPlay').hidden=false;setTimeout(()=>{const v=document.querySelector('#phoneBox video');if(v&&!v.paused)document.getElementById('rtcPlay').hidden=true;},1000);showStatus('previewStatus','Permintaan putar dikirim. Menunggu frame video; periksa koneksi VMOS dan coba putar ulang.','warn');rtcLogEvent('startPlay dipanggil');}catch(e){rtcLogEvent('startPlay gagal',e?.message||String(e));showStatus('previewStatus','Video belum dapat diputar: '+e.message,'bad');}}
async function stopRtcStream(){if(rtcRefreshInProgress){showStatus('previewStatus','Refresh layar sedang berjalan. Tunggu sampai selesai sebelum memutus Live.','warn');return;}rtcSetWanted(false);if(rtcReconnectTimer){clearTimeout(rtcReconnectTimer);rtcReconnectTimer=null;}const e=rtcEngine;rtcEngine=null;rtcStarting=false;document.getElementById('rtcStop').disabled=true;if(e){try{await e.stop();showStatus('previewStatus','Live diputus manual. Auto-start dinonaktifkan.');}catch(err){showStatus('previewStatus','Live dihentikan; ada pesan saat menutup: '+err.message,'warn');}}else showStatus('previewStatus','Live berhenti. Auto-start dinonaktifkan.');await rtcReleaseWakeLock();document.getElementById('rtcStart').disabled=false;document.getElementById('rtcPlaceholder').style.display='block';}
async function changeStreamQuality(){if(!rtcEngine){showStatus('previewStatus','Preset kualitas disimpan. Berlaku saat live dihubungkan.');return;}try{const q=streamPreset();await rtcEngine.setStreamConfig({definitionId:q.resolution,framerateId:q.frameRate,bitrateId:q.bitrate},false);showStatus('previewStatus','Kualitas stream diubah: '+q.label,'good');}catch(e){showStatus('previewStatus','Tidak dapat mengubah kualitas: '+e.message,'bad');}}
async function sendRemoteText(){if(!rtcEngine){showStatus('previewStatus','Hubungkan live terlebih dahulu.','warn');return;}const text=document.getElementById('remoteText').value;if(!text){showStatus('previewStatus','Teks masih kosong.','warn');return;}try{await rtcEngine.sendInputString(text,false);showStatus('previewStatus','Teks dikirim ke kolom aktif di cloud phone.','good');}catch(e){showStatus('previewStatus','Gagal mengirim teks: '+e.message,'bad');}}
async function copyTextToPhoneClipboard(){if(!rtcEngine){showStatus('previewStatus','Hubungkan live terlebih dahulu.','warn');return;}const text=document.getElementById('remoteText').value;if(!text){showStatus('previewStatus','Teks masih kosong.','warn');return;}try{rtcEngine.sendInputClipper(text,false);showStatus('previewStatus','Teks disalin ke clipboard Android VMOS. Tekan lama pada kolom tujuan lalu pilih Tempel.','good');}catch(e){showStatus('previewStatus','Gagal menyalin ke clipboard VMOS: '+e.message,'bad');}}
const credentialsRestored=loadCredentials();let initialView='screen';try{const savedView=sessionStorage.getItem('vmos_active_view');if(['screen','profiles','add'].includes(savedView))initialView=savedView;}catch(e){}
showView(initialView);
document.getElementById('apiSettings').open=!credentialsRestored;
if(credentialsRestored&&rtcWantOnLoad()){rtcWanted=true;showView('screen');setTimeout(()=>startRtcStream(false),900);}
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible'&&rtcWanted){rtcAcquireWakeLock();if(rtcEngine){try{rtcEngine.resumeAllSubscribedStream(2);}catch(e){}}}});
window.addEventListener('online',()=>{if(rtcWanted&&rtcConnectionState!==3&&rtcConnectionState!==5)rtcScheduleReconnect('Internet kembali aktif',1500);});
window.addEventListener('beforeunload',()=>{if(rtcEngine){try{rtcEngine.stop();}catch(_){}}});
</script></body></html>'''


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "VMOSWAProfileManager/35.0"

    def log_message(self, fmt, *args):
        # Never log request bodies or API credentials.
        return

    def send_json(self, status, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path not in ("/", "/index.html"):
            self.send_json(404, {"ok": False, "error": "Halaman tidak ditemukan."})
            return
        data = HTML_PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Content-Length tidak valid.") from exc
        if length <= 0 or length > 16384:
            raise ValueError("Ukuran permintaan tidak valid.")
        try:
            obj = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("JSON permintaan tidak valid.") from exc
        if not isinstance(obj, dict):
            raise ValueError("Format permintaan harus berupa object JSON.")
        return obj

    @staticmethod
    def credentials(payload):
        return {
            "access_key": str(payload.get("access_key", "")),
            "secret_key": str(payload.get("secret_key", "")),
            "pad_code": str(payload.get("pad_code", "")),
        }

    def run_and_reply(self, credentials, command):
        output, item = submit_shell(credentials, command)
        return output, item

    def do_POST(self):
        try:
            payload = self.read_json()
            credentials = self.credentials(payload)

            if self.path == "/api/users":
                result = sync_profiles(credentials)
                self.send_json(200, {"ok": True, "profiles": result["profiles"], "raw": result["raw"]})
                return

            if self.path == "/api/open":
                inventory = sync_profiles(credentials)
                uid = valid_profile_id(payload.get("user_id"))
                output, item = submit_shell(credentials, open_profile_command(uid), allow_failed_task=True)
                if "WA_LAUNCH_OK:" not in (output or ""):
                    details = output or task_output(item) or "(VMOS tidak mengembalikan output ADB)"
                    task_state = item.get("taskStatus", "tidak dilaporkan") if isinstance(item, dict) else "?"
                    raise RuntimeError(f"Android belum mengonfirmasi WhatsApp terbuka pada user {uid}. Status task VMOS: {task_state}.\n{details}")
                with PROFILE_LOCK:
                    profile_name = PROFILES.get(uid, f"WA {uid}")
                self.send_json(200, {"ok": True, "user_id": uid, "name": profile_name, "profiles": inventory["profiles"], "output": output, "task": item})
                return

            if self.path in ("/api/create", "/api/create-batch"):
                is_batch = self.path == "/api/create-batch"
                with PROFILE_CREATE_LOCK:
                    # Always refresh first: profile names/capacity must not rely on a stale browser cache.
                    inventory = sync_profiles(credentials)
                    if is_batch:
                        count = 5
                        names = build_batch_profile_names(payload.get("base_name"), count)
                    else:
                        count = 1
                        names = [validate_profile_name(payload.get("name"))]

                    with PROFILE_LOCK:
                        existing_names = {name.casefold() for name in PROFILES.values()}
                        current_count = len(PROFILES)
                    if current_count + count > MAX_MANAGED_PROFILES:
                        raise ValueError(f"Sisa kapasitas aplikasi kurang dari {count} profil. Saat ini {current_count}/{MAX_MANAGED_PROFILES}; tidak ada profil dibuat.")
                    duplicate = next((name for name in names if name.casefold() in existing_names), None)
                    if duplicate:
                        raise ValueError(f"Nama profil '{duplicate}' sudah digunakan. Tidak ada profil dibuat.")

                    results = []
                    failure = None
                    for name in names:
                        try:
                            created = create_managed_profile(credentials, name)
                            results.append(created)
                        except Exception as create_error:
                            failure = f"Gagal saat membuat '{name}': {create_error}"
                            break

                    try:
                        final_inventory = sync_profiles(credentials)
                        final_profiles = final_inventory["profiles"]
                        installed_by_id = {p["id"]: p["installed"] for p in final_profiles}
                        for entry in results:
                            entry["installed"] = bool(installed_by_id.get(entry["user_id"], False))
                    except Exception as sync_error:
                        final_profiles = inventory["profiles"]
                        if failure:
                            failure += "\n"
                        failure = (failure or "") + "Daftar akhir gagal disinkronkan: " + str(sync_error)

                    if not results:
                        raise RuntimeError(failure or "Tidak ada profil yang berhasil dibuat.")

                    if is_batch:
                        self.send_json(200, {
                            "ok": True,
                            "created_count": len(results),
                            "requested_count": 5,
                            "partial": len(results) < 5 or bool(failure),
                            "results": results,
                            "failure": failure,
                            "profiles": final_profiles,
                        })
                    else:
                        item = results[0]
                        self.send_json(200, {
                            "ok": True,
                            "user_id": item["user_id"],
                            "name": item["name"],
                            "installed": item["installed"],
                            "output": item["output"],
                            "task": item["task"],
                            "profiles": final_profiles,
                        })
                    return

            if self.path == "/api/rtc-token":
                pad_code = credentials["pad_code"].strip()
                if not pad_code:
                    raise ValueError("Pad Code wajib diisi.")
                token_started = time.monotonic()
                print("[RTC] Permintaan token diterima; menghubungi VMOS STS API (timeout 20 detik)...")
                token_response = api_post(credentials, STS_TOKEN_PATH, {"padCode": pad_code}, timeout=20)
                token_data = token_response.get("data")
                token = token_data.get("token") if isinstance(token_data, dict) else None
                if not token:
                    raise RuntimeError("VMOS merespons, tetapi token WebRTC tidak ada pada data.token. Periksa respons API/akun VMOS.")
                print(f"[RTC] Token WebRTC diterima setelah {time.monotonic() - token_started:.1f} detik. Nilai token tidak dicatat.")
                self.send_json(200, {"ok": True, "token": str(token)})
                return

            self.send_json(404, {"ok": False, "error": "Endpoint tidak ditemukan."})
        except ValueError as exc:
            self.send_json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:
            if self.path == "/api/rtc-token":
                print(f"[RTC] STS token gagal ({type(exc).__name__}): {str(exc)[:500]}")
            self.send_json(502, {"ok": False, "error": str(exc)})


def find_available_port():
    """Use one stable origin so browser-stored API credentials survive restarts."""
    return 8887


def main():
    port = find_available_port()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)
    except OSError as exc:
        raise RuntimeError(
            "Port 8887 masih dipakai server dashboard sebelumnya. Hentikan skrip lama dari Pyto, lalu jalankan v35 sekali."
        ) from exc
    server.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print("=" * 58)
    print("VMOS WA Profile Manager v35 aktif")
    print("Buka di Safari:", url)
    print("Fitur: Live cloud phone, pindah WA, tambah 5 WA sekaligus")
    print("User sistem di bawah ID 10 dilindungi; ID 10–16 hanya dikelola jika flag managed terdeteksi.")
    print("Kredensial disimpan di localStorage browser pada origin tetap 127.0.0.1:8887; server hanya di 127.0.0.1.")
    print("Hentikan skrip Python untuk mematikan dashboard.")
    print("=" * 58)
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
