"""winapp/launcher.py — η εφαρμογή Windows: αναβάθμιση κώδικα χωρίς να χαθούν δεδομένα, εικονίδιο, ορίσματα backend."""
import importlib.util
import os

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("launcher", os.path.join(HERE, "winapp", "launcher.py"))
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


def _w(p, s):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)


def _r(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def test_sync_copies_updates_and_keeps_user_files(tmp_path):
    src, dst = str(tmp_path / "bundle"), str(tmp_path / "local")
    _w(os.path.join(src, ".build_id"), "a")
    _w(os.path.join(src, "netwatch.py"), "v1")
    _w(os.path.join(src, "old.py"), "x")
    _w(os.path.join(src, "rules", "default.yaml"), "r1")
    assert launcher.sync_app(src, dst) is True
    assert _r(os.path.join(dst, "netwatch.py")) == "v1"
    assert launcher.sync_app(src, dst) is False  # ίδιο build → τίποτα

    # ο χρήστης έχει ιστορικό, config και δικούς του κανόνες
    _w(os.path.join(dst, "data", "netwatch.db"), "history")
    _w(os.path.join(dst, "config.yaml"), "mine")
    _w(os.path.join(dst, "rules", "local.yaml"), "my rules")

    # νέο build: αλλάζει το netwatch.py, φεύγει το old.py
    _w(os.path.join(src, ".build_id"), "b")
    _w(os.path.join(src, "netwatch.py"), "v2")
    os.remove(os.path.join(src, "old.py"))
    _w(os.path.join(src, "config.yaml"), "should not overwrite")
    assert launcher.sync_app(src, dst) is True
    assert _r(os.path.join(dst, "netwatch.py")) == "v2"
    assert not os.path.exists(os.path.join(dst, "old.py"))
    assert _r(os.path.join(dst, "data", "netwatch.db")) == "history"
    assert _r(os.path.join(dst, "config.yaml")) == "mine"
    assert _r(os.path.join(dst, "rules", "local.yaml")) == "my rules"
    assert _r(os.path.join(dst, "rules", "default.yaml")) == "r1"


def test_backend_args():
    a = launcher.backend_args("demo", parent=42)
    assert a[:2] == ["-c", launcher.BOOT] and a[2].endswith("netwatch.py") and "--no-open" in a and "--demo" in a
    assert a[a.index("--parent-pid") + 1] == "42" and a[a.index("--port-file") + 1] == launcher.PORTFILE
    p = launcher.backend_args("pcap", "C:\\x y\\a.pcap")
    assert p[-3:] == ["--pcap", "C:\\x y\\a.pcap", "--loop"]
    assert "--demo" not in launcher.backend_args("live")


def test_bootstrap_runs_script_with_its_folder_on_path(tmp_path):
    import subprocess
    import sys
    _w(str(tmp_path / "helper.py"), "X = 41\n")
    _w(str(tmp_path / "main.py"), "import sys, helper\nprint(helper.X + 1, sys.argv[1:], __name__)\n")
    # -I: όπως η embeddable με ._pth, ο φάκελος του script ΔΕΝ μπαίνει μόνος του στο path
    out = subprocess.run([sys.executable, "-I", "-c", launcher.BOOT, str(tmp_path / "main.py"), "--demo"],
                         capture_output=True, text=True, cwd=str(tmp_path.parent)).stdout
    assert out.strip() == "42 ['--demo'] __main__"


def test_level_of():
    assert launcher.level_of({}) == "idle"
    assert launcher.level_of({"high": 1, "med": 3}) == "bad"
    assert launcher.level_of({"high": 0, "med": 2}) == "warn"
    assert launcher.level_of({"high": 0, "med": 0}) == "ok"
    assert launcher.level_of({"high": 0, "med": 0, "wifi": {"level": "warn"}}) == "warn"
    assert launcher.level_of({"high": 0, "med": 1, "wifi": {"level": "bad"}}) == "bad"


def test_shield_icon():
    pytest.importorskip("PIL")
    for lvl, n in (("idle", 0), ("ok", 0), ("warn", 7), ("bad", 123)):
        im = launcher.shield(lvl, n)
        assert im.size == (64, 64) and im.mode == "RGBA"
        assert im.getpixel((32, 30))[3] == 255  # η ασπίδα είναι γεμάτη στο κέντρο
        assert im.getpixel((1, 62))[3] == 0  # διάφανη γωνία


def test_mode_request_from_dashboard(tmp_path, monkeypatch):
    """Ο πίνακας γράφει mode-request.json → ο launcher αλλάζει λειτουργία μία φορά· παλιά αιτήματα αγνοούνται."""
    import json
    import time
    req = str(tmp_path / "mode-request.json")
    monkeypatch.setattr(launcher, "MODE_REQ", req)
    app = launcher.App.__new__(launcher.App)
    calls = []
    app.launch = lambda mode=None, pcap=None, admin=None, open_after=True: calls.append((mode, admin))
    app.check_mode_request()
    assert calls == []
    _w(req, json.dumps({"mode": "live-admin", "t": time.time()}))
    app.check_mode_request()
    assert calls == [("live", True)] and not os.path.exists(req)
    _w(req, json.dumps({"mode": "demo", "t": time.time() - 3600}))
    app.check_mode_request()
    assert calls == [("live", True)] and not os.path.exists(req)
    _w(req, json.dumps({"mode": "live", "t": time.time()}))
    app.check_mode_request()
    assert calls[-1] == ("live", False)


def test_window_opens_maximized_not_fixed_size():
    src = _r(os.path.join(HERE, "winapp", "launcher.py"))
    assert "--start-maximized" in src and "--window-size" not in src


def test_update_handoff_only_moves_a_checked_folder(tmp_path, monkeypatch):
    """«Επανεκκίνηση» μετά από ενημέρωση: μόνο φάκελος μέσα στο update/ με NetWatch.exe, μόνο πρόσφατο αίτημα."""
    import json
    import time
    bundle, upd, req = tmp_path / "Apps" / "NetWatch", tmp_path / "update", tmp_path / "update-request.json"
    _w(str(bundle / "NetWatch.exe"), "old")
    new = upd / "x" / "NetWatch"
    _w(str(new / "NetWatch.exe"), "new")
    assert launcher.write_bundle_info(str(bundle), str(tmp_path / "bundle.json"))
    assert json.loads(_r(str(tmp_path / "bundle.json")))["bundle"] == str(bundle)

    def ask(d, t=None):
        _w(str(upd / "ready.json"), json.dumps({"dir": d}))
        _w(str(req), json.dumps({"t": t or time.time(), "action": "apply"}))
        return launcher.pending_update(str(bundle), str(upd), str(req))

    assert launcher.pending_update(str(bundle), str(upd), str(req)) is None   # κανένα αίτημα
    assert ask(str(new)) == os.path.abspath(str(new)) and not req.exists()     # το αίτημα «καταναλώνεται»
    assert ask(str(new), t=time.time() - 3600) is None                       # παλιό αίτημα
    assert ask(str(bundle)) is None                                            # έξω από το update/ → όχι
    assert ask(str(upd / "x" / ".." / ".." / "Apps" / "NetWatch")) is None    # ούτε με «..»
    cmd = launcher.apply_cmd(str(new), str(bundle), pid=1234, upd=str(upd))
    assert "-WaitPid" in cmd and "1234" in cmd and cmd[cmd.index("-New") + 1] == str(new)
    assert "Move-Item" in launcher.APPLY_PS1 and ".previous" in launcher.APPLY_PS1


def test_ready_update_is_applied_at_startup_once(tmp_path):
    """Κατεβασμένη+ελεγμένη ενημέρωση → εφαρμόζεται στην επόμενη εκκίνηση· αν αποτύχει, δεν ξαναδοκιμάζεται σε βρόχο."""
    import json
    bundle, upd = tmp_path / "Apps" / "NetWatch", tmp_path / "update"
    _w(str(bundle / "NetWatch.exe"), "old")
    assert launcher.startup_update(str(bundle), str(upd)) is None  # τίποτα έτοιμο
    new = upd / "x" / "NetWatch"
    _w(str(new / "NetWatch.exe"), "new")
    _w(str(upd / "ready.json"), json.dumps({"dir": str(new), "version": "9.0.0"}))
    assert launcher.startup_update(str(bundle), str(upd)) == os.path.abspath(str(new))
    assert (upd / "attempted").exists()
    # ο φάκελος δεν μετακινήθηκε (π.χ. σε χρήση) → την επόμενη φορά καθάρισμα + σημείωση για τον backend
    assert launcher.startup_update(str(bundle), str(upd)) is None and not upd.exists()
    assert json.loads(_r(str(tmp_path / "update-failed.json")))["version"] == "9.0.0"
    # ψεύτικο ready.json που δείχνει έξω από το update/ → αγνοείται και σβήνεται
    _w(str(upd / "ready.json"), json.dumps({"dir": str(bundle)}))
    assert launcher.startup_update(str(bundle), str(upd)) is None and not upd.exists()


def test_live_instance_detects_dead_and_alive(tmp_path, monkeypatch):
    port_file = tmp_path / "port"
    monkeypatch.setattr(launcher, "PORTFILE", str(port_file))
    # κανένα αρχείο port → None
    assert launcher.live_instance(timeout=0.1) is None
    port_file.write_text("8765")
    # υπάρχει port αλλά κανείς δεν απαντά → None (μπαγιάτικο· η νέα έκδοση θα ξεκινήσει)
    def boom(*a, **k):
        raise OSError("connection refused")
    monkeypatch.setattr(launcher.urllib.request, "urlopen", boom)
    assert launcher.live_instance(timeout=0.1) is None

    # απαντά → επιστρέφει το port (η τρέχουσα έκδοση ανοίγει απλώς το παράθυρο)
    class R:
        def read(self, *_):
            return b"{"
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    monkeypatch.setattr(launcher.urllib.request, "urlopen", lambda *a, **k: R())
    assert launcher.live_instance(timeout=0.1) == 8765


# ---------------- έλεγχος πριν από την εκκίνηση: ποτέ σιωπηλή αποτυχία ----------------
def _bundle(tmp_path, skip=()):
    b = str(tmp_path / "NetWatch")
    for rel in launcher.REQUIRED:
        if rel not in skip:
            _w(os.path.join(b, rel), "x")
    return b


def test_preflight_passes_when_everything_is_there(tmp_path):
    assert launcher.preflight(_bundle(tmp_path)) is None


def test_preflight_explains_antivirus_removed_files(tmp_path):
    """Βρέθηκε σε πραγματικά Windows 11: το antivirus έσβησε αρχεία, ο χρήστης το απενεργοποίησε, και η εφαρμογή
    συνέχιζε να μην ανοίγει — χωρίς κανένα μήνυμα. Τα αρχεία μένουν σβησμένα· πρέπει να το πούμε."""
    gone = os.path.join("python", "python.exe")
    msg = launcher.preflight(_bundle(tmp_path, skip=(gone,)))
    assert msg and "antivirus" in msg and "αποσυμπίεσε ξανά" in msg and gone in msg
    assert "εξαίρεση" in msg and "μένουν σβησμένα" in msg


def test_preflight_explains_running_from_inside_the_zip(tmp_path):
    b = str(tmp_path / "NetWatch-windows-x64.zip" / "NetWatch")
    os.makedirs(b)
    msg = launcher.preflight(b)
    assert msg and "Εξαγωγή όλων" in msg and "antivirus" not in msg


def test_main_reports_errors_instead_of_dying_silently(monkeypatch, tmp_path):
    shown = []
    monkeypatch.setattr(launcher, "message", lambda text, title="NetWatch", yesno=False: shown.append((title, text)) or False)
    monkeypatch.setattr(launcher, "SUPPORT", str(tmp_path))
    monkeypatch.setattr(launcher, "LOG", str(tmp_path / "netwatch.log"))
    monkeypatch.setattr(launcher, "_main", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(launcher.sys, "argv", ["NetWatch.exe"])
    launcher.main()
    assert shown and "σφάλμα" in shown[0][0] and "RuntimeError: boom" in shown[0][1] and "netwatch.log" in shown[0][1]
    assert "RuntimeError: boom" in _r(str(tmp_path / "netwatch.log"))


# ---------------- χωρίς PyInstaller: μικρός εκκινητής + η ενσωματωμένη Python ----------------
def _read(*parts):
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), *parts), encoding="utf-8") as f:
        return f.read()


def test_build_does_not_use_pyinstaller():
    """Το «κέλυφος» του PyInstaller το χρησιμοποιούν και κακόβουλα προγράμματα: τα antivirus έβγαζαν την εφαρμογή «ιό»
    σε πραγματικά Windows 11. Το NetWatch.exe είναι πια ένας μικρός, αναγνώσιμος εκκινητής."""
    ps1 = _read("winapp", "build.ps1")
    assert "-m PyInstaller" not in ps1 and "pip install --disable-pip-version-check -q pyinstaller" not in ps1
    assert "csc.exe" in ps1 and "winapp\\NetWatch.cs" in ps1 and "launcher.py" in ps1
    assert "pystray pillow" in ps1                      # το εικονίδιο μπαίνει στην ενσωματωμένη Python


def test_exe_launcher_only_starts_the_bundled_python():
    cs = _read("winapp", "NetWatch.cs")
    assert "pythonw.exe" in cs and "launcher.py" in cs and "NETWATCH_BUNDLE" in cs
    assert "antivirus" in cs and "Εξαγωγή όλων" in cs   # αν λείπει η Python, το λέει ο ίδιος ο εκκινητής
    for bad in ("WebClient", "HttpClient", "Assembly.Load", "VirtualAlloc", "FromBase64String", "Registry"):
        assert bad not in cs, bad                       # τίποτα πέρα από «ξεκίνα την Python»


def test_packaged_mode_comes_from_the_exe_launcher(tmp_path):
    import subprocess
    import sys
    code = ("import sys; sys.path.insert(0, 'winapp'); import launcher as m; "
            "print(m.PACKAGED, m.FROZEN, m.BUNDLE == sys.argv[1], m.python_exe())")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {**os.environ, "NETWATCH_BUNDLE": str(tmp_path)}
    out = subprocess.run([sys.executable, "-c", code, str(tmp_path)], cwd=root, env=env, capture_output=True, text=True)
    # εγκατεστημένη εφαρμογή χωρίς φάκελο python\: ποτέ η Python του συστήματος στη θέση της
    assert out.stdout.split() == ["True", "False", "True", "None"], out.stderr
    assert not launcher.PACKAGED


def test_required_files_cover_the_new_layout():
    for rel in ("launcher.py", os.path.join("python", "pythonw.exe")):
        assert rel in launcher.REQUIRED
    assert "tkinter" not in _read("winapp", "launcher.py").replace("Χωρίς tkinter", "")   # η ενσωματωμένη Python δεν το έχει
    # ΠΡΟΣΟΧΗ: μην καλέσεις εδώ το open_file_dialog σε Windows — ανοίγει πραγματικό παράθυρο και το CI κολλάει για πάντα
    if not launcher.IS_WIN:
        assert launcher.open_file_dialog("x", [("Όλα", "*.*")]) is None


# ---------------- το Live απέτυχε → Demo με καθαρό μήνυμα (COMODO: «Η εφαρμογή απομονώθηκε») ----------------
CRASH_LOG = """Δεν βρέθηκε interface — δώσε -i "Wi-Fi"
Fatal Python error: _enter_buffered_busy: could not acquire lock
Python runtime state: finalizing (tstate=0x00007ffb9cb1dd50)

Current thread 0x00000bc8 (most recent call first):
  <no Python frame>

Extension modules: _cffi_backend, yaml._yaml (total: 2)
"""


def test_fail_reason_skips_python_shutdown_noise():
    """Σε πραγματικό PC το παράθυρο έδειχνε «Python runtime state: finalizing…» — δεν λέει τίποτα σε άνθρωπο."""
    assert launcher.fail_reason(CRASH_LOG) == 'Δεν βρέθηκε interface — δώσε -i "Wi-Fi"'
    assert launcher.fail_reason("") == "" and launcher.fail_reason("Fatal Python error: x") == "Fatal Python error: x"


def test_live_failure_message_explains_demo_network_and_isolation():
    msg = launcher.live_failed_text(CRASH_LOG)
    assert "Demo" in msg and "Δεν βρέθηκε interface" in msg and "finalizing" not in msg
    assert "απομονώθηκε" in msg and "Μην το απομονώσεις" in msg and "συνδεδεμένος" in msg


def test_live_failure_falls_back_to_demo_once_and_keeps_live_as_the_saved_mode():
    src = _read("winapp", "launcher.py")
    assert 'self.launch("demo", open_after=open_after, fallback=False, remember=False)' in src
    assert 'elif mode == "live" and fallback:' in src and "if remember:" in src


def test_spawn_retries_without_handle_list_on_winerror_87(monkeypatch):
    """Σε πραγματικό PC: «Το NetWatch δεν ξεκίνησε: [WinError 87] Η παράμετρος είναι εσφαλμένη»."""
    calls = []

    def fake(cmd, **kw):
        calls.append(kw)
        if kw.get("close_fds") is not False:
            e = OSError("param")
            e.winerror = 87
            raise e
        return "proc"
    monkeypatch.setattr(launcher.subprocess, "Popen", fake)
    assert launcher.spawn(["x"], cwd=".") == "proc"
    assert len(calls) == 2 and calls[1]["close_fds"] is False and calls[1]["cwd"] == "."

    def other(cmd, **kw):
        e = OSError("no file")
        e.winerror = 2
        raise e
    monkeypatch.setattr(launcher.subprocess, "Popen", other)
    import pytest
    with pytest.raises(OSError):
        launcher.spawn(["x"])                             # άλλα λάθη δεν κρύβονται


# ---------------- αρχεία «._*» του macOS (Mac → USB → PC): η εφαρμογή δεν άνοιγε ----------------
APPLEDOUBLE = b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        " + b"\x00\x02\x00\x00\x00\x09\xff\xfe\xb0" * 20


def test_sync_app_skips_and_removes_macos_junk(tmp_path):
    src, dst = tmp_path / "app", tmp_path / "installed"
    _w(str(src / ".build_id"), "b2")
    _w(str(src / "rules" / "default.yaml"), "rules: []\n")
    for junk in ("._default.yaml", ".DS_Store"):
        (src / "rules" / junk).write_bytes(APPLEDOUBLE)
    (src / "._netwatch.py").write_bytes(APPLEDOUBLE)
    _w(str(dst / ".build_id"), "b1")                                     # παλιότερη εγκατάσταση που τα είχε ήδη αντιγράψει
    os.makedirs(str(dst / "rules"))
    (dst / "rules" / "._default.yaml").write_bytes(APPLEDOUBLE)
    assert launcher.sync_app(str(src), str(dst))
    assert sorted(os.listdir(str(dst / "rules"))) == ["default.yaml"]
    assert not os.path.exists(str(dst / "._netwatch.py"))
    assert launcher.junk("._x.yaml") and launcher.junk("Thumbs.db") and not launcher.junk(".build_id")


def test_log_since_ignores_older_starts(tmp_path):
    p = str(tmp_path / "netwatch.log")
    old = 'Δεν βρέθηκε interface — δώσε -i "Wi-Fi"\n'.encode("utf-8")
    with open(p, "wb") as f:
        f.write(old + "UnicodeDecodeError: τωρινό λάθος\n".encode("utf-8"))
    now = launcher.log_since(p, len(old))
    assert "τωρινό λάθος" in now and "interface" not in now
    assert launcher.log_since(str(tmp_path / "none.log"), 0) == ""
    assert "Live ως διαχειριστής" in launcher.live_failed_text(now)
