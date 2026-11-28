"""NetWatch για Windows — η «εφαρμογή»: εικονίδιο στο system tray + παράθυρο, όπως το NetWatch.app στο Mac.

Ο φάκελος της εφαρμογής (φτιάχνεται από το winapp/build.ps1):
    NetWatch.exe        μικρός εκκινητής (winapp/NetWatch.cs): τρέχει το launcher.py με την python/pythonw.exe
    launcher.py         αυτό το πρόγραμμα
    python/             ενσωματωμένη Python (embeddable) + scapy/pyyaml/paho
    app/                ο κώδικας του NetWatch

Στην πρώτη εκκίνηση (και μετά από κάθε αναβάθμιση) ο κώδικας αντιγράφεται στο %LOCALAPPDATA%\\NetWatch\\app,
όπου μένουν και το ιστορικό (data/) και το config.yaml. Έτσι ο φάκελος της εφαρμογής μπορεί να είναι και
μόνο για ανάγνωση (π.χ. Program Files). Το backend τρέχει ως ξεχωριστή διεργασία (python netwatch.py) και κλείνει
μόνο του όταν κλείσει αυτό το πρόγραμμα (--parent-pid).

Ο πίνακας ανοίγει στο Edge σε «app mode» (δικό του παράθυρο, χωρίς γραμμή διευθύνσεων). Το Edge υπάρχει σε κάθε
Windows 10/11. Αν λείπει, ανοίγει ο προεπιλεγμένος browser.

    NetWatch.exe              κανονική εκκίνηση
    NetWatch.exe --selftest   για το CI: αντιγραφή κώδικα, backend σε demo, GET /api/status, τέλος (κωδικός 0 = OK)
"""
import ctypes
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

IS_WIN = os.name == "nt"
FROZEN = getattr(sys, "frozen", False)
# Τρέχουμε ως εγκατεστημένη εφαρμογή; (το NetWatch.exe δίνει τον φάκελό της στο NETWATCH_BUNDLE· παλιά: PyInstaller)
PACKAGED = FROZEN or bool(os.environ.get("NETWATCH_BUNDLE"))
BUNDLE = os.environ.get("NETWATCH_BUNDLE") or (os.path.dirname(sys.executable) if FROZEN else
                                               os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dist", "NetWatch"))
SRC = os.path.join(BUNDLE, "app")
SUPPORT = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "NetWatch")
APPDIR = os.path.join(SUPPORT, "app")
LOG = os.path.join(SUPPORT, "netwatch.log")
PORTFILE = os.path.join(SUPPORT, "port")
SETTINGS = os.path.join(SUPPORT, "settings.json")
MODE_REQ = os.path.join(SUPPORT, "mode-request.json")  # ο πίνακας ζητά Live/Demo (POST /api/app/mode)
BUNDLE_INFO = os.path.join(SUPPORT, "bundle.json")  # πού είναι το NetWatch.exe — για τον updater του backend
UPDATE_DIR = os.path.join(SUPPORT, "update")
UPDATE_REQ = os.path.join(SUPPORT, "update-request.json")  # «Επανεκκίνηση τώρα» μετά από ενημέρωση
KEEP = {"data", "config.yaml", os.path.join("rules", "local.yaml")}  # δικά σου — δεν τα πειράζει η αναβάθμιση
NPCAP_URL = "https://npcap.com/#download"
CREATE_NO_WINDOW = 0x08000000
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def python_exe():
    for name in ("python.exe",):
        p = os.path.join(BUNDLE, "python", name)
        if os.path.isfile(p):
            return p
    return sys.executable if not PACKAGED else None  # σε ανάπτυξη: η ίδια Python


# ---------------- ρυθμίσεις ----------------
def load_settings():
    try:
        with open(SETTINGS, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_settings(**kw):
    s = load_settings()
    s.update(kw)
    os.makedirs(SUPPORT, exist_ok=True)
    with open(SETTINGS, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=1)


# ---------------- αντιγραφή κώδικα (όπως το rsync --delete του Mac) ----------------
def _kept(rel):
    rel = os.path.normpath(rel)
    return any(rel == k or rel.startswith(k + os.sep) for k in KEEP)


def junk(name):
    """Αρχεία που αφήνουν πίσω τους macOS/Windows όταν αντιγράφεις τον φάκελο (π.χ. Mac → USB → PC): δεν είναι κώδικας.
    Το «._default.yaml» του macOS διαβαζόταν ως κανόνας και έριχνε το backend."""
    return name.startswith("._") or name in (".DS_Store", "Thumbs.db", "desktop.ini")


def sync_app(src=SRC, dst=APPDIR):
    """Αντιγράφει τον κώδικα αν άλλαξε το build. Δεν αγγίζει data/, config.yaml, rules/local.yaml."""
    stamp = os.path.join(src, ".build_id")
    mine = os.path.join(dst, ".build_id")
    try:
        new = open(stamp, encoding="utf-8").read().strip()
    except OSError:
        new = str(time.time())
    try:
        if open(mine, encoding="utf-8").read().strip() == new:
            return False
    except OSError:
        pass
    os.makedirs(dst, exist_ok=True)
    wanted = set()
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        rel_root = os.path.relpath(root, src)
        os.makedirs(os.path.join(dst, rel_root), exist_ok=True)
        for f in files:
            if junk(f):
                continue
            rel = os.path.normpath(os.path.join(rel_root, f))
            wanted.add(rel)
            if not _kept(rel):
                shutil.copy2(os.path.join(src, rel), os.path.join(dst, rel))
    for root, dirs, files in os.walk(dst, topdown=False):
        rel_root = os.path.relpath(root, dst)
        if _kept(rel_root) and rel_root != ".":
            continue
        for f in files:
            rel = os.path.normpath(os.path.join(rel_root, f))
            if rel not in wanted and not _kept(rel) and "__pycache__" not in rel:
                try:
                    os.remove(os.path.join(dst, rel))
                except OSError:
                    pass
    return True


# ---------------- αυτόματη ενημέρωση ----------------
# Ο backend (updater.py) κατεβάζει, ελέγχει υπογραφή/SHA-256 και αποσυμπιέζει στο UPDATE_DIR. Τα αρχεία του
# φακέλου της εφαρμογής είναι κλειδωμένα όσο τρέχει, οπότε την αλλαγή την κάνει αυτό το script αφού κλείσουμε.
APPLY_PS1 = r"""param([int]$WaitPid, [string]$Bundle, [string]$New, [string]$Log, [switch]$NoStart)
$ErrorActionPreference = 'Stop'
function Say($m) { Add-Content -LiteralPath $Log -Value ("[update] " + (Get-Date -Format s) + " " + $m) }
try { Wait-Process -Id $WaitPid -Timeout 60 -ErrorAction SilentlyContinue } catch {}
Start-Sleep -Seconds 2
$prev = "$Bundle.previous"
$moved = $false
for ($i = 0; $i -lt 30 -and -not $moved; $i++) {
  try {
    if (Test-Path -LiteralPath $prev) { Remove-Item -LiteralPath $prev -Recurse -Force }
    Move-Item -LiteralPath $Bundle -Destination $prev
    $moved = $true
  } catch { Start-Sleep -Seconds 1 }
}
if (-not $moved) { Say "the app folder is still in use - update not applied"; if (-not $NoStart) { Start-Process -FilePath (Join-Path $Bundle 'NetWatch.exe') }; exit 1 }
try {
  Move-Item -LiteralPath $New -Destination $Bundle
  Say "updated $Bundle (old version kept as $prev)"
} catch {
  Say ("could not move the new version: " + $_)
  Move-Item -LiteralPath $prev -Destination $Bundle
}
if (-not $NoStart) { Start-Process -FilePath (Join-Path $Bundle 'NetWatch.exe') }
"""


def write_bundle_info(bundle=BUNDLE, path=BUNDLE_INFO):
    """Λέει στον backend πού είναι το NetWatch.exe (ο backend τρέχει από αντίγραφο στο %LOCALAPPDATA%)."""
    if not os.path.isfile(os.path.join(bundle, "NetWatch.exe")):
        return False
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"bundle": os.path.abspath(bundle)}, f)
    return True


def ready_dir(bundle=BUNDLE, upd=UPDATE_DIR):
    """Ο φάκελος της ελεγμένης νέας έκδοσης (από το ready.json του backend) ή None."""
    try:
        with open(os.path.join(upd, "ready.json"), encoding="utf-8") as f:
            new = json.load(f).get("dir") or ""
    except (OSError, ValueError, AttributeError):
        return None
    new = os.path.abspath(new)
    # μόνο φάκελος μέσα στο UPDATE_DIR, με NetWatch.exe — τίποτα άλλο δεν μετακινείται
    if os.path.commonpath([new, os.path.abspath(upd)]) != os.path.abspath(upd) or not os.path.isfile(os.path.join(new, "NetWatch.exe")):
        return None
    parent = os.path.dirname(os.path.abspath(bundle))
    try:  # μπορούμε να γράψουμε δίπλα στον φάκελο της εφαρμογής; (όχι π.χ. στο Program Files)
        probe = os.path.join(parent, ".nw-write-test")
        open(probe, "w").close()
        os.remove(probe)
    except OSError:
        return None
    return new


def pending_update(bundle=BUNDLE, upd=UPDATE_DIR, req=UPDATE_REQ, now=None):
    """Αν ο πίνακας ζήτησε «Επανεκκίνηση» και υπάρχει ελεγμένη νέα έκδοση → ο φάκελός της, αλλιώς None."""
    try:
        with open(req, encoding="utf-8") as f:
            r = json.load(f)
        os.remove(req)
    except (OSError, ValueError):
        return None
    if (now or time.time()) - float(r.get("t") or 0) > 120:
        return None
    return ready_dir(bundle, upd)


def startup_update(bundle=BUNDLE, upd=UPDATE_DIR):
    """Στην εκκίνηση: έτοιμη ενημέρωση → εφαρμόζεται τώρα (μία προσπάθεια· αν απέτυχε, τη σβήνουμε)."""
    try:
        if not os.path.isdir(upd):
            return None
        mark = os.path.join(upd, "attempted")
        new = ready_dir(bundle, upd)
        if new and os.path.exists(mark):  # προσπαθήσαμε και ο φάκελος είναι ακόμα εδώ → απέτυχε· ο backend δεν την ξανακατεβάζει μόνος του
            try:
                with open(os.path.join(upd, "ready.json"), encoding="utf-8") as f:
                    ver = json.load(f).get("version")
                with open(os.path.join(os.path.dirname(os.path.abspath(upd)), "update-failed.json"), "w", encoding="utf-8") as f:
                    json.dump({"version": ver, "t": time.time()}, f)
            except (OSError, ValueError, AttributeError):
                pass
        if not new or os.path.exists(mark):
            # τίποτα έτοιμο, ήδη εφαρμοσμένη (ο x/NetWatch μετακινήθηκε) ή αποτυχημένη προσπάθεια → καθάρισμα
            shutil.rmtree(upd, ignore_errors=True)
            return None
        open(mark, "w").close()
        return new
    except OSError:
        return None


def apply_cmd(new, bundle=BUNDLE, pid=None, upd=UPDATE_DIR):
    ps1 = os.path.join(upd, "apply.ps1")
    with open(ps1, "w", encoding="utf-8-sig") as f:
        f.write(APPLY_PS1)
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
            "-File", ps1, "-WaitPid", str(pid or os.getpid()), "-Bundle", os.path.abspath(bundle), "-New", new, "-Log", LOG]


# ---------------- backend ----------------
def npcap_installed():
    root = os.environ.get("SystemRoot", r"C:\Windows")
    # Npcap: System32\Npcap\wpcap.dll · σε «WinPcap API-compatible Mode» και System32\wpcap.dll
    # (Sysnative: αν τρέχουμε 32-bit σε 64-bit Windows, το System32 «ανακατευθύνεται» στο SysWOW64)
    return any(os.path.exists(os.path.join(root, d, *f)) for d in ("System32", "Sysnative")
               for f in (("Npcap", "wpcap.dll"), ("wpcap.dll",)))


# Η embeddable Python έχει αρχείο ._pth: τότε ΔΕΝ βάζει τον φάκελο του script στο sys.path και αγνοεί το PYTHONPATH.
# Γι' αυτό ξεκινάμε με αυτό το μικρό bootstrap, που προσθέτει τον φάκελο του NetWatch και τρέχει το netwatch.py.
BOOT = ("import os, runpy, sys; p = sys.argv[1]; sys.path.insert(0, os.path.dirname(p)); "
        "sys.argv = sys.argv[1:]; runpy.run_path(p, run_name='__main__')")


def backend_args(mode, pcap=None, parent=None):
    a = ["-c", BOOT, os.path.join(APPDIR, "netwatch.py"), "--no-open", "--port-file", PORTFILE,
         "--parent-pid", str(parent or os.getpid())]
    if mode == "demo":
        a.append("--demo")
    elif mode == "pcap":
        a += ["--pcap", pcap or "", "--loop"]
    return a


class Backend:
    def __init__(self):
        self.proc = None
        self.port = None
        self.mode = None
        self.admin_pid = None

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}" if self.port else None

    def start(self, mode, pcap=None, admin=False):
        self.stop()
        self.mode, self.port = mode, None
        try:
            os.remove(PORTFILE)
        except OSError:
            pass
        try:
            self.log_start = os.path.getsize(LOG)   # ό,τι γράφτηκε πριν ανήκει σε παλιότερη εκκίνηση
        except OSError:
            self.log_start = 0
        py = python_exe()
        if not py:
            raise RuntimeError("Λείπει η ενσωματωμένη Python (φάκελος python\\ δίπλα στο NetWatch.exe).")
        args = ["-X", "utf8"] + backend_args(mode, pcap)
        env = {**os.environ, "PYTHONUTF8": "1", "NETWATCH_NO_REEXEC": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        if admin:
            self.admin_pid = run_as_admin(py, args, APPDIR)
            return
        log = open(LOG, "ab")
        self.proc = spawn([py] + args, cwd=APPDIR, env=env, stdin=subprocess.DEVNULL, stdout=log,
                          stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        log.close()

    def wait_ready(self, timeout=90):
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                with open(PORTFILE, encoding="utf-8") as f:
                    self.port = int(f.read().strip())
                return True
            except (OSError, ValueError):
                pass
            if self.proc is not None and self.proc.poll() is not None:
                return False
            time.sleep(0.25)
        return False

    def get(self, path, timeout=3):
        with urllib.request.urlopen(self.base + path, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def post(self, path, body=None, timeout=3):
        req = urllib.request.Request(self.base + path, data=json.dumps(body or {}).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()

    def stop(self):
        if self.port:
            try:
                self.post("/api/shutdown", timeout=1.5)
            except Exception:
                pass
        if self.proc is not None:
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc, self.port = None, None


def spawn(cmd, **kw):
    """subprocess.Popen που αντέχει το [WinError 87] «Η παράμετρος είναι εσφαλμένη».
    Βρέθηκε σε πραγματικό PC (εκκίνηση ως διαχειριστής, με antivirus σε απομόνωση): τα Windows αρνήθηκαν τη «λίστα
    επιτρεπόμενων handles» που στέλνει η Python όταν ανακατευθύνει την έξοδο. Ξαναδοκιμάζουμε χωρίς αυτή τη λίστα
    (close_fds=False) — τα αρχεία της Python δεν κληρονομούνται έτσι κι αλλιώς, εκτός από όσα δίνουμε ρητά."""
    try:
        return subprocess.Popen(cmd, **kw)
    except OSError as e:
        if getattr(e, "winerror", None) != 87 or kw.get("close_fds") is False:
            raise
        return subprocess.Popen(cmd, **{**kw, "close_fds": False})


def run_as_admin(exe, args, cwd):
    """Το backend ως διαχειριστής (UAC). Η έξοδος πάει στο netwatch.log μέσω cmd /c."""
    line = subprocess.list2cmdline([exe] + args) + f' >> "{LOG}" 2>&1'
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", f'/d /c "{line}"', cwd, 0)
    if r <= 32:
        raise RuntimeError("Δεν δόθηκαν δικαιώματα διαχειριστή.")
    return True


# ---------------- παράθυρο ----------------
def find_edge():
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        if base:
            p = os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")
            if os.path.isfile(p):
                return p
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe") as k:
            return winreg.QueryValue(k, None)
    except Exception:
        return None


def open_window(url):
    edge = find_edge()
    if edge:
        prof = os.path.join(SUPPORT, "window")
        subprocess.Popen([edge, f"--app={url}", f"--user-data-dir={prof}", "--no-first-run",
                          "--no-default-browser-check", "--start-maximized"], creationflags=CREATE_NO_WINDOW)
    else:
        webbrowser.open(url)


def open_file_dialog(title, filters, initialdir=None):
    """Το κανονικό παράθυρο «Άνοιγμα αρχείου» των Windows (comdlg32) → διαδρομή ή None.
    Χωρίς tkinter: η ενσωματωμένη Python δεν το έχει, και δεν χρειάζεται ολόκληρο Tcl/Tk για ένα παράθυρο."""
    if not IS_WIN:
        return None
    from ctypes import wintypes

    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [("lStructSize", wintypes.DWORD), ("hwndOwner", wintypes.HWND), ("hInstance", wintypes.HINSTANCE),
                    ("lpstrFilter", wintypes.LPCWSTR), ("lpstrCustomFilter", wintypes.LPWSTR), ("nMaxCustFilter", wintypes.DWORD),
                    ("nFilterIndex", wintypes.DWORD), ("lpstrFile", wintypes.LPWSTR), ("nMaxFile", wintypes.DWORD),
                    ("lpstrFileTitle", wintypes.LPWSTR), ("nMaxFileTitle", wintypes.DWORD), ("lpstrInitialDir", wintypes.LPCWSTR),
                    ("lpstrTitle", wintypes.LPCWSTR), ("Flags", wintypes.DWORD), ("nFileOffset", wintypes.WORD),
                    ("nFileExtension", wintypes.WORD), ("lpstrDefExt", wintypes.LPCWSTR), ("lCustData", wintypes.LPARAM),
                    ("lpfnHook", ctypes.c_void_p), ("lpTemplateName", wintypes.LPCWSTR), ("pvReserved", ctypes.c_void_p),
                    ("dwReserved", wintypes.DWORD), ("FlagsEx", wintypes.DWORD)]
    buf = ctypes.create_unicode_buffer(4096)
    ofn = OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
    ofn.lpstrFilter = "".join(f"{name}\0{pattern}\0" for name, pattern in filters) + "\0"
    ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
    ofn.nMaxFile = len(buf)
    ofn.lpstrTitle = title
    if initialdir and os.path.isdir(initialdir):
        ofn.lpstrInitialDir = initialdir
    ofn.Flags = 0x00080000 | 0x00001000 | 0x00000800 | 0x00000008  # EXPLORER | FILEMUSTEXIST | PATHMUSTEXIST | NOCHANGEDIR
    ok = ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ofn))
    return os.path.normpath(buf.value) if ok and buf.value else None


def message(text, title="NetWatch", yesno=False):
    if not IS_WIN:
        print(f"{title}: {text}")
        return False
    flags = (0x04 if yesno else 0x00) | 0x40  # MB_YESNO | MB_ICONINFORMATION
    return ctypes.windll.user32.MessageBoxW(None, text, title, flags) == 6  # IDYES


# ---------------- εκκίνηση με τα Windows ----------------
def autostart(enable=None):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
        if enable is None:
            try:
                winreg.QueryValueEx(k, "NetWatch")
                return True
            except OSError:
                return False
        if enable:
            exe = os.path.join(BUNDLE, "NetWatch.exe") if PACKAGED else sys.executable  # όχι η pythonw.exe: το NetWatch.exe
            winreg.SetValueEx(k, "NetWatch", 0, winreg.REG_SZ, f'"{exe}"')
        else:
            try:
                winreg.DeleteValue(k, "NetWatch")
            except OSError:
                pass
        return enable


# ---------------- εικονίδιο ----------------
COLORS = {"ok": (34, 160, 90), "warn": (230, 170, 20), "bad": (220, 50, 50), "idle": (120, 128, 140)}


def shield(level="idle", count=0, size=64):
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 64
    pts = [(32, 4), (56, 12), (56, 30), (50, 46), (32, 60), (14, 46), (8, 30), (8, 12)]
    d.polygon([(x * s, y * s) for x, y in pts], fill=COLORS.get(level, COLORS["idle"]) + (255,))
    if count:
        txt = str(count) if count < 100 else "99+"
        try:
            font = ImageFont.truetype("segoeuib.ttf", int((30 if len(txt) < 3 else 20) * s))
        except OSError:
            try:
                font = ImageFont.load_default(size=int(28 * s))  # Pillow ≥ 10.1
            except TypeError:
                font = ImageFont.load_default()
        box = d.textbbox((0, 0), txt, font=font)
        w, h = box[2] - box[0], box[3] - box[1]
        d.text(((size - w) / 2 - box[0], (size - h) / 2 - box[1]), txt, fill="white", font=font)
    elif level == "ok":
        d.line([(20 * s, 32 * s), (29 * s, 41 * s), (45 * s, 23 * s)], fill="white", width=int(6 * s))
    return img


def level_of(st):
    if not st:
        return "idle"
    lvl = "bad" if st.get("high") else "warn" if st.get("med") else "ok"
    wl = (st.get("wifi") or {}).get("level")
    if wl == "bad" or (wl == "warn" and lvl == "ok"):
        lvl = wl
    return lvl


# ---------------- η εφαρμογή ----------------
class App:
    MODES = {"live": "Live (πραγματική κίνηση)", "demo": "Demo (προσομοίωση)", "pcap": "Αρχείο pcap"}

    def __init__(self):
        self.backend = Backend()
        s = load_settings()
        self.mode = s.get("mode") or "live"   # 1η φορά: Live (αν λείπει το Npcap, το launch ρωτά και πέφτει σε Demo)
        # Αν είχε πέσει σε Demo ΜΟΝΟ επειδή έλειπε το Npcap και τώρα εγκαταστάθηκε → πίσω σε Live αυτόματα
        if s.get("no_npcap") and npcap_installed():
            self.mode = "live"
        self.pcap = s.get("pcap")
        self.admin = bool(s.get("admin"))
        self.status = {}
        self.msg = "Ξεκινά…"
        self.icon = None
        self.opened = False

    # --- backend ---
    def launch(self, mode=None, pcap=None, admin=None, open_after=True, fallback=True, remember=True):
        mode = mode or self.mode
        admin = self.admin if admin is None else admin
        no_npcap = mode == "live" and not npcap_installed()
        if no_npcap:
            if message("Για Live καταγραφή χρειάζεται το δωρεάν Npcap.\n\nΝα ανοίξει η σελίδα λήψης; "
                       "(Στην εγκατάσταση άφησε τσεκαρισμένο το «WinPcap API-compatible Mode».)\n\n"
                       "Μέχρι τότε ξεκινά σε Demo.", yesno=True):
                webbrowser.open(NPCAP_URL)
            mode = "demo"
        if mode == "pcap" and not (pcap and os.path.isfile(pcap)):
            mode = "demo"
        self.mode, self.pcap, self.admin = mode, pcap, admin and mode == "live"
        if remember:                               # όχι όταν πέσαμε προσωρινά σε Demo: την επόμενη φορά ξαναδοκιμάζει Live
            save_settings(mode=mode, pcap=pcap, admin=self.admin, no_npcap=no_npcap)
        self.status, self.msg = {}, "Ξεκινά…"
        self.refresh_icon()

        def run():
            try:
                self.backend.start(mode, pcap, admin=self.admin)
            except Exception as e:
                self.msg = str(e)
                self.refresh_icon()
                message(f"Το NetWatch δεν ξεκίνησε:\n{e}")
                return
            if self.backend.wait_ready():
                self.msg = ""
                if open_after:
                    self.open()
                self.poll()
            elif mode == "live" and fallback:
                # Το Live απέτυχε (χωρίς δίκτυο, antivirus σε απομόνωση…): μην αφήσεις τον χρήστη χωρίς εφαρμογή
                message(live_failed_text(log_since(LOG, getattr(self.backend, "log_start", 0))))
                self.launch("demo", open_after=open_after, fallback=False, remember=False)
            else:
                self.msg = "Το backend δεν ξεκίνησε"
                self.refresh_icon()
                if message("Το NetWatch δεν ξεκίνησε.\n\n" + tail(LOG, 6) + "\n\nΝα ανοίξει το αρχείο καταγραφής;", yesno=True):
                    os.startfile(LOG)
        threading.Thread(target=run, daemon=True).start()

    def poll(self):
        try:
            self.status = self.backend.get("/api/status") if self.backend.port else {}
        except Exception:
            self.status = {}
        self.refresh_icon()

    def poller(self):
        while True:
            time.sleep(2)
            self.check_mode_request()
            self.check_update_request()
            if self.backend.port:
                self.poll()

    def check_update_request(self):
        new = pending_update()
        if not new:
            return
        try:
            open(os.path.join(UPDATE_DIR, "attempted"), "w").close()
        except OSError:
            pass
        self.msg = "Ενημέρωση…"
        self.refresh_icon()
        subprocess.Popen(apply_cmd(new), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         cwd=SUPPORT, creationflags=0x00000008 | 0x00000200 if IS_WIN else 0)  # DETACHED | NEW_GROUP: ζει μετά από εμάς
        self.quit()
        # Σιγουριά: να κλείσει γρήγορα η διεργασία ώστε το apply.ps1 να προχωρήσει και να μη «μαντώσει» το mutex single-instance.
        threading.Timer(4, lambda: os._exit(0)).start()

    def check_mode_request(self):
        """Ο πίνακας (κουμπί «Πέρασε σε Live») γράφει mode-request.json· εμείς κάνουμε την αλλαγή, όπως από το μενού."""
        try:
            with open(MODE_REQ, encoding="utf-8") as f:
                req = json.load(f)
        except (OSError, ValueError):
            return
        try:
            os.remove(MODE_REQ)
        except OSError:
            pass
        if time.time() - float(req.get("t") or 0) > 60:  # παλιό αίτημα (π.χ. από προηγούμενη εκτέλεση)
            return
        m = req.get("mode")
        if m == "live-admin":
            self.launch("live", admin=True)
        elif m in ("live", "demo"):
            self.launch(m, admin=False)

    # --- tray ---
    def refresh_icon(self):
        if not self.icon:
            return
        st = self.status
        self.icon.icon = shield(level_of(st) if st else "idle", int(st.get("alerts") or 0) if st else 0)
        mode = self.MODES.get(self.mode, self.mode)
        if self.msg:
            self.icon.title = f"NetWatch — {self.msg}"[:127]
        else:
            self.icon.title = f"NetWatch · {mode} · {st.get('alerts', 0)} ειδοποιήσεις"[:127]
        self.icon.update_menu()

    def open(self, *_):
        if self.backend.base:
            open_window(self.backend.base)

    def open_browser(self, *_):
        if self.backend.base:
            webbrowser.open(self.backend.base)

    def pick_pcap(self, *_):
        def ask():
            p = open_file_dialog("Άνοιγμα καταγραφής", [("Καταγραφές", "*.pcap;*.pcapng;*.cap"), ("Όλα", "*.*")],
                                 os.path.join(APPDIR, "samples"))
            if p:
                self.launch("pcap", os.path.normpath(p))
        threading.Thread(target=ask, daemon=True).start()

    def quit(self, *_):
        self.msg = "Κλείνει…"
        self.backend.stop()
        self.icon.stop()

    def menu(self):
        import pystray
        I = pystray.MenuItem  # noqa: E741
        st = self.status

        def header(_):
            if self.msg:
                return self.msg
            return f"{st.get('alerts', 0)} ειδοποιήσεις · {st.get('high', 0)} υψηλές · {st.get('med', 0)} μεσαίες"

        def mode_item(m, label):
            return I(label, lambda *_: self.launch(m, admin=False), checked=lambda _: self.mode == m and not self.admin, radio=True)

        return pystray.Menu(
            I("Άνοιγμα NetWatch", self.open, default=True),
            I(header, None, enabled=False),
            pystray.Menu.SEPARATOR,
            mode_item("live", "Live — πραγματική κίνηση"),
            I("Live ως διαχειριστής (μπλοκάρισμα IP)", lambda *_: self.launch("live", admin=True),
              checked=lambda _: self.mode == "live" and self.admin, radio=True),
            mode_item("demo", "Demo — προσομοίωση επιθέσεων"),
            I("Άνοιγμα αρχείου pcap…", self.pick_pcap, checked=lambda _: self.mode == "pcap", radio=True),
            pystray.Menu.SEPARATOR,
            I("Άνοιγμα στον browser", self.open_browser),
            I("Φάκελος δεδομένων", lambda *_: os.startfile(SUPPORT)),
            I("Αρχείο καταγραφής", lambda *_: os.path.exists(LOG) and os.startfile(LOG)),
            I("Εκκίνηση μαζί με τα Windows", lambda *_: autostart(not autostart()), checked=lambda _: autostart()),
            pystray.Menu.SEPARATOR,
            I("Έξοδος", self.quit),
        )

    def run(self):
        import pystray
        self.icon = pystray.Icon("NetWatch", shield(), "NetWatch", menu=self.menu())

        def setup(icon):
            icon.visible = True
            try:
                sync_app()
            except Exception as e:
                message(f"Δεν μπόρεσα να ετοιμάσω τον φάκελο {APPDIR}:\n{e}")
                icon.stop()
                return
            try:
                os.remove(MODE_REQ)
            except OSError:
                pass
            self.launch()
            threading.Thread(target=self.poller, daemon=True).start()
            # 1η φορά: τα Windows 11 κρύβουν τα νέα εικονίδια στο «^» — λέμε πού είναι η ασπίδα
            if not load_settings().get("tray_hint"):
                save_settings(tray_hint=True)
                try:
                    icon.notify("Το NetWatch τρέχει στην ασπίδα 🛡 κάτω δεξιά (αν δεν φαίνεται, πάτα το βελάκι ^ δίπλα στο ρολόι). "
                                "Live/Demo αλλάζεις και από τον ίδιο τον πίνακα: πάτα το σήμα DEMO/LIVE πάνω αριστερά.", "NetWatch")
                except Exception:
                    pass
        self.icon.run(setup)


def tail(path, n):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return "".join(f.readlines()[-n:]).strip()
    except OSError:
        return ""


def log_since(path, pos, limit=4000):
    """Μόνο ό,τι έγραψε η ΤΩΡΙΝΗ εκκίνηση (από τη θέση pos): παλιό λάθος στο log δεν πρέπει να φαίνεται σαν τωρινό."""
    try:
        with open(path, "rb") as f:
            f.seek(max(0, pos))
            return f.read()[-limit:].decode("utf-8", "replace")
    except OSError:
        return ""


_NOISE = ("Python runtime state", "Current thread", "<no Python frame>", "Extension modules", "Fatal Python error",
          "Traceback", "  File ")


def fail_reason(log_text):
    """Η τελευταία γραμμή του log που λέει κάτι σε άνθρωπο (όχι τα εσωτερικά της Python στο κλείσιμο)."""
    lines = [ln.strip() for ln in (log_text or "").splitlines() if ln.strip()]
    good = [ln for ln in lines if not ln.startswith(tuple(n.strip() for n in _NOISE))]
    return (good or lines or [""])[-1][:300]


def live_failed_text(log_text):
    why = fail_reason(log_text)
    return ("Η καταγραφή Live δεν ξεκίνησε. Το NetWatch ανοίγει σε Demo (προσομοίωση).\n\n"
            + (f"Αιτία: {why}\n\n" if why else "")
            + "Τι να ελέγξεις:\n"
            "1. Είναι ο υπολογιστής συνδεδεμένος σε δίκτυο (Wi-Fi ή καλώδιο);\n"
            "2. Αν ένα antivirus έδειξε «Η εφαρμογή απομονώθηκε» (π.χ. COMODO), το NetWatch τρέχει σε απομόνωση "
            "και δεν βλέπει το δίκτυο. Διάλεξε «Μην το απομονώσεις» και άνοιξε ξανά το NetWatch.\n"
            "3. Αν το Npcap εγκαταστάθηκε «μόνο για διαχειριστές», διάλεξε από το μενού «Live ως διαχειριστής».\n\n"
            "Από το μενού της ασπίδας (κάτω δεξιά) γυρνάς σε Live όποτε θέλεις.")


def live_instance(timeout=1.5):
    """Αν τρέχει ήδη ΖΩΝΤΑΝΟ NetWatch (το /api/status απαντά) → το port του, αλλιώς None."""
    try:
        with open(PORTFILE, encoding="utf-8") as f:
            port = int(f.read().strip())
        urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=timeout).read(1)
        return port
    except Exception:  # noqa: BLE001 — δίκτυο/αρχείο: θεωρούμε ότι δεν τρέχει ζωντανό
        return None


def single_instance():
    """True αν είμαστε οι πρώτοι. Αλλιώς, μόνο αν τρέχει ΖΩΝΤΑΝΟ παράθυρο το ανοίγουμε και κλείνουμε·
    αν το mutex έμεινε «μπαγιάτικο» (π.χ. αμέσως μετά από ενημέρωση), ξεκινάμε κανονικά αντί να κλείσουμε σιωπηλά."""
    if not IS_WIN:
        return True
    ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\NetWatchTray")
    if ctypes.windll.kernel32.GetLastError() != 183:  # ERROR_ALREADY_EXISTS → είμαστε οι πρώτοι
        return True
    port = live_instance()
    if port:
        open_window(f"http://127.0.0.1:{port}")
        return False
    return True  # το mutex υπάρχει αλλά κανένα ζωντανό παράθυρο → ξεκινάμε (αλλιώς «δεν άνοιγε ποτέ» μετά το update)


def selftest():
    """Για το CI: αντιγραφή κώδικα → backend σε demo → /api/status → τέλος. Γράφει το αποτέλεσμα στο selftest.txt."""
    out = os.path.join(SUPPORT, "selftest.txt")
    os.makedirs(SUPPORT, exist_ok=True)
    b = Backend()
    ok, info = False, ""
    try:
        sync_app()
        b.start("demo")
        if b.wait_ready(120):
            for _ in range(20):
                st = b.get("/api/status", timeout=5)
                if st.get("mode") == "demo":
                    ok, info = True, f"port {b.port}, mode {st.get('mode')}, alerts {st.get('alerts')}"
                    break
                time.sleep(0.5)
        else:
            info = "το backend δεν ξεκίνησε:\n" + tail(LOG, 20)
    except Exception as e:
        info = f"{type(e).__name__}: {e}\n" + tail(LOG, 20)
    finally:
        b.stop()
    with open(out, "w", encoding="utf-8") as f:
        f.write(("OK " if ok else "FAIL ") + info + "\n")
    return 0 if ok else 1


# Τι πρέπει να υπάρχει δίπλα στο NetWatch.exe για να ξεκινήσει (σχετικά με τον φάκελο της εφαρμογής)
REQUIRED = ("launcher.py", os.path.join("python", "python.exe"), os.path.join("python", "pythonw.exe"),
            os.path.join("python", "Lib", "site-packages", "pystray", "__init__.py"),
            os.path.join("python", "Lib", "site-packages", "scapy", "__init__.py"),
            os.path.join("app", "netwatch.py"), os.path.join("app", "server.py"), os.path.join("app", "index.html"))


def preflight(bundle=BUNDLE):
    """→ None αν όλα είναι στη θέση τους, αλλιώς κείμενο για τον χρήστη (γιατί δεν ανοίγει και τι να κάνει).

    Δύο συνηθισμένες αιτίες που η εφαρμογή «δεν κάνει τίποτα»: (α) έτρεξε μέσα από το zip, χωρίς αποσυμπίεση·
    (β) ένα antivirus έσβησε ή έβαλε σε καραντίνα αρχεία της — και μένουν σβησμένα και αφού το απενεργοποιήσεις."""
    missing = [r for r in REQUIRED if not os.path.isfile(os.path.join(bundle, r))]
    if not missing:
        return None
    low = bundle.lower()
    in_zip = ".zip" in low or ("\\temp\\" in low and not os.path.isdir(os.path.join(bundle, "app")))
    lines = ["Το NetWatch δεν μπορεί να ξεκινήσει: λείπουν αρχεία του.", ""]
    if in_zip:
        lines += ["Φαίνεται ότι το άνοιξες μέσα από το αρχείο .zip.",
                  "Κάνε πρώτα δεξί κλικ στο zip → «Εξαγωγή όλων…» και άνοιξε το NetWatch.exe από τον φάκελο που θα δημιουργηθεί."]
    else:
        lines += ["Συνήθως φταίει ένα antivirus που έσβησε ή έβαλε σε καραντίνα αρχεία της εφαρμογής.",
                  "Τα αρχεία μένουν σβησμένα ακόμα κι αν μετά απενεργοποιήσεις το antivirus.", "",
                  "Τι να κάνεις:",
                  "1. Στο antivirus, βάλε εξαίρεση για αυτόν τον φάκελο.",
                  "2. Σβήσε τον φάκελο και αποσυμπίεσε ξανά το zip.",
                  "3. Άνοιξε ξανά το NetWatch.exe."]
    lines += ["", "Λείπουν:"] + ["  • " + m for m in missing[:5]] + ["", "Φάκελος: " + bundle]
    return "\n".join(lines)


def main():
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    if "--preflight" in sys.argv:  # για το CI: τυπώνει τι λείπει και τελειώνει (χωρίς παράθυρο)
        problem = preflight()
        print(problem or "OK")
        sys.exit(1 if problem else 0)
    problem = preflight() if PACKAGED else None
    if problem:
        message(problem, "NetWatch — δεν ξεκινά")
        return
    try:
        _main()
    except Exception as e:  # noqa: BLE001 — η εφαρμογή δεν έχει κονσόλα: χωρίς αυτό θα έκλεινε χωρίς να πει τίποτα
        import traceback
        try:
            os.makedirs(SUPPORT, exist_ok=True)
            with open(LOG, "a", encoding="utf-8") as f:
                f.write("\n[launcher] " + traceback.format_exc())
        except OSError:
            pass
        message(f"Το NetWatch σταμάτησε με σφάλμα:\n\n{type(e).__name__}: {e}\n\nΛεπτομέρειες στο αρχείο:\n{LOG}", "NetWatch — σφάλμα")


def _main():
    os.makedirs(SUPPORT, exist_ok=True)
    if not single_instance():
        return
    try:
        write_bundle_info()
    except OSError:
        pass
    new = startup_update()
    if new:  # 🔄 κατεβασμένη + ελεγμένη νέα έκδοση: αλλάζει ο φάκελος και ανοίγει η νέα (το apply.ps1 περιμένει να κλείσουμε)
        try:
            subprocess.Popen(apply_cmd(new), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             cwd=SUPPORT, creationflags=0x00000008 | 0x00000200 if IS_WIN else 0)
            return
        except OSError:
            pass
    App().run()


if __name__ == "__main__":
    main()
