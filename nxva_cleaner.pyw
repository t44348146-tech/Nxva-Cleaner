"""Nxva Cleaner - PC protection, download guard and junk cleaner for Windows 10/11.

Run:  double-click nxva_cleaner.pyw
Needs only Python 3.9+ from python.org (no pip installs).

The malware detection is done by Microsoft Defender, which is already in
Windows. This program turns its protection up, watches your Downloads folder,
and holds each new file until it is scanned and you click Yes.
"""
import base64
import ctypes
import hashlib
import json
import os
import queue
import stat
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from pathlib import Path

try:
    import winreg
except ImportError:  # not Windows
    winreg = None

APP = "Nxva Cleaner"
HELD_NAME = "_Nxva_Held"
HELD_EXT = ".held"
PARTIAL = (".crdownload", ".part", ".partial", ".tmp", ".opdownload", ".download")
NO_WINDOW = 0x08000000

# Rules that block common malware behaviour (Defender attack surface reduction).
ASR_RULES = [
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",  # programs launched from email
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a",  # Office starting other programs
    "3b576869-a4ec-4529-8536-b80a7769e899",  # Office creating programs
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc",  # disguised scripts
    "d3e037e1-3eb8-44c8-a917-57927947596d",  # scripts launching downloads
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",  # password theft from Windows
    "c1db55ab-c21a-4637-bb3f-a12568109d35",  # ransomware
    "e6db77e5-3df2-4cf1-b95a-636979351e5b",  # malware hiding in WMI
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",  # untrusted programs on USB
]
_IDS = ",".join(ASR_RULES)

HARDEN = [
    ("Real-time protection",
     "Set-MpPreference -DisableRealtimeMonitoring $false "
     "-DisableBehaviorMonitoring $false -DisableIOAVProtection $false "
     "-DisableScriptScanning $false -DisableRemovableDriveScanning $false"),
    ("Cloud protection (high)",
     "Set-MpPreference -MAPSReporting Advanced "
     "-SubmitSamplesConsent SendSafeSamples -CloudBlockLevel High "
     "-CloudExtendedTimeout 50"),
    ("Block junk and unwanted apps", "Set-MpPreference -PUAProtection Enabled"),
    ("Block known dangerous websites",
     "Set-MpPreference -EnableNetworkProtection Enabled"),
    ("Block ransomware and script tricks",
     f"Add-MpPreference -AttackSurfaceReductionRules_Ids {_IDS} "
     "-AttackSurfaceReductionRules_Actions "
     + ",".join(["Enabled"] * len(ASR_RULES))),
    ("Firewall on, uninvited connections blocked",
     "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True "
     "-DefaultInboundAction Block"),
    ("Old unsafe file sharing (SMB1) off",
     "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"),
    ("Latest virus definitions", "Update-MpSignature"),
]
RELAX = [
    ("Script and ransomware rules removed",
     f"Remove-MpPreference -AttackSurfaceReductionRules_Ids {_IDS}"),
    ("Website blocking back to default",
     "Set-MpPreference -EnableNetworkProtection Disabled"),
    ("Cloud protection back to default",
     "Set-MpPreference -CloudBlockLevel Default -CloudExtendedTimeout 0"),
]
RENEW_IP = [
    ("Get a new address from the router",
     "ipconfig /release | Out-Null; Start-Sleep 3; ipconfig /renew | Out-Null; "
     "ipconfig /flushdns | Out-Null"),
]
ADMIN_JOBS = {"harden": HARDEN, "relax": RELAX, "renew-ip": RENEW_IP}


# ---------------------------------------------------------------- helpers

def powershell(script, env=None, timeout=300):
    script = ("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
              "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script)
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, creationflags=NO_WINDOW, env={**os.environ, **(env or {})})


def do_admin_job(job, result_file):
    """Runs in the separate, elevated copy of this program."""
    results = []
    for label, command in ADMIN_JOBS[job]:
        try:
            ok = powershell(command).returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        results.append([label, ok])
    Path(result_file).write_text(json.dumps(results), encoding="utf-8")


def run_as_admin(job):
    """Ask Windows for admin rights and run one job. None means it did not run."""
    folder = Path(os.environ["LOCALAPPDATA"]) / "NxvaCleaner"
    folder.mkdir(parents=True, exist_ok=True)
    result = folder / f"result-{uuid.uuid4().hex}.json"
    args = subprocess.list2cmdline(
        [str(Path(__file__).resolve()), "--admin-job", job, str(result)])
    try:
        powershell("Start-Process -FilePath $env:SHIELD_EXE -ArgumentList "
                   "$env:SHIELD_ARGS -Verb RunAs -Wait -WindowStyle Hidden",
                   env={"SHIELD_EXE": sys.executable, "SHIELD_ARGS": args},
                   timeout=900)
        return json.loads(result.read_text(encoding="utf-8"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    finally:
        result.unlink(missing_ok=True)


def downloads_folder():
    key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
            value, _ = winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E476B}")
            return Path(os.path.expandvars(value))
    except OSError:
        return Path.home() / "Downloads"


def find_defender():
    platform = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / \
        "Microsoft" / "Windows Defender" / "Platform"
    try:
        found = list(platform.glob("*/MpCmdRun.exe"))
    except OSError:
        found = []
    if found:
        return max(found, key=lambda p: p.stat().st_mtime)
    fallback = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / \
        "Windows Defender" / "MpCmdRun.exe"
    return fallback if fallback.exists() else None


def scan_file(path):
    """Return 'clean', 'threat' or 'error'. Anything unclear is an error, not clean."""
    exe = find_defender()
    if not exe:
        return "error"
    try:
        r = subprocess.run(
            [str(exe), "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"],
            capture_output=True, text=True, errors="replace",
            timeout=900, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return "error"
    if not Path(path).exists():
        return "threat"  # Defender's live protection removed it mid-scan
    if r.returncode == 0:
        return "clean"
    # Code 2 means "threat found" OR "scan failed", so check the text as well.
    if r.returncode == 2 and "Threat  " in r.stdout:
        return "threat"
    return "error"


def file_details(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    signer = "No verified publisher"
    try:
        r = powershell("$s = Get-AuthenticodeSignature -LiteralPath $env:SHIELD_FILE; "
                       "if ($s.Status -eq 'Valid') { "
                       "$s.SignerCertificate.GetNameInfo('SimpleName', $false) }",
                       env={"SHIELD_FILE": str(path)}, timeout=60)
        signer = r.stdout.strip() or signer
    except (OSError, subprocess.SubprocessError):
        pass
    return digest.hexdigest(), signer


def pc_status():
    r = powershell(
        "$m = Get-MpComputerStatus; [pscustomobject]@{"
        "live=$m.RealTimeProtectionEnabled; tamper=$m.IsTamperProtected; "
        "age=$m.AntivirusSignatureAge; "
        "fw=(@(Get-NetFirewallProfile | Where-Object {$_.Enabled -ne 'True'}).Count -eq 0)"
        "} | ConvertTo-Json", timeout=60)
    return json.loads(r.stdout)


def public_ip():
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=10) as r:
            return r.read(64).decode("ascii", "replace").strip()
    except OSError:
        return "unknown (no connection?)"


# --------------------------------------------------------- download guard

class DownloadGuard:
    """Moves new downloads into a holding folder until the user approves them."""

    def __init__(self, folder, scanner=scan_file, details=file_details):
        self.folder = Path(folder)
        self.held = self.folder / HELD_NAME
        self.scanner, self.details = scanner, details
        self.lock = threading.Lock()
        self.events = queue.Queue()   # results for the window to show
        self.jobs = queue.Queue()     # held files waiting for a scan
        self.sizes = {}
        self.held.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            ctypes.windll.kernel32.SetFileAttributesW(str(self.held), 2)  # hidden
        # Files already here when the guard starts are left alone.
        self.known = {n: s.st_ino for n, s in self._files().items()}
        # Undecided files from last time get asked about again.
        for path in self.held.glob(f"*/*{HELD_EXT}"):
            self.jobs.put(path)

    def _files(self):
        out = {}
        with os.scandir(self.folder) as entries:
            for e in entries:
                try:
                    if not e.is_file(follow_symlinks=False):
                        continue
                    if e.name.lower().endswith(PARTIAL) or e.name.lower() == "desktop.ini":
                        continue
                    info = os.stat(e.path)
                    if info.st_size:
                        out[e.name] = info
                except OSError:
                    continue
        return out

    def tick(self):
        """Hold any new file whose size has stopped changing."""
        with self.lock:
            files = self._files()
            self.known = {n: i for n, i in self.known.items() if n in files
                          or i in {s.st_ino for s in files.values()}}
            trusted = set(self.known.values())
            sizes = {}
            for name, info in files.items():
                if name in self.known or info.st_ino in trusted:
                    self.known[name] = info.st_ino
                    continue
                if self.sizes.get(name) != info.st_size:
                    sizes[name] = info.st_size
                    continue
                slot = self.held / uuid.uuid4().hex
                target = slot / (name + HELD_EXT)
                try:
                    slot.mkdir()
                    os.rename(self.folder / name, target)
                except OSError:          # still open in the browser: try again
                    sizes[name] = info.st_size
                    try:
                        slot.rmdir()
                    except OSError:
                        pass
                    continue
                self.jobs.put(target)
            self.sizes = sizes

    def scan(self, path):
        info = {"path": path, "name": path.name[:-len(HELD_EXT)],
                "size": 0, "sha": "", "signer": ""}
        try:
            info["size"] = path.stat().st_size
            info["verdict"] = self.scanner(path)
            if info["verdict"] == "clean":
                info["sha"], info["signer"] = self.details(path)
        except FileNotFoundError:
            info["verdict"] = "threat"   # removed by Defender while held
        except OSError as e:             # 225/226: Windows refused, file has a virus
            info["verdict"] = "threat" if getattr(e, "winerror", 0) in (225, 226) else "error"
        self.events.put(info)

    def allow(self, path):
        name = path.name[:-len(HELD_EXT)]
        with self.lock:
            target, n = self.folder / name, 1
            while target.exists():
                target = self.folder / f"{Path(name).stem} ({n}){Path(name).suffix}"
                n += 1
            os.rename(path, target)
            self.known[target.name] = target.stat().st_ino
        path.parent.rmdir()
        return target

    @staticmethod
    def reject(path):
        path.unlink(missing_ok=True)
        try:
            path.parent.rmdir()
        except OSError:
            pass

    def start(self):
        def watch():
            while True:
                try:
                    self.tick()
                except OSError:
                    pass
                time.sleep(1)

        def work():
            while True:
                self.scan(self.jobs.get())

        for target in (watch, work):
            threading.Thread(target=target, daemon=True).start()


# ---------------------------------------------------------------- cleaner

DAY = 86400


def is_link(info):
    """True for symlinks and Windows junctions, which are never followed."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def junk_files(root, min_age, now=None):
    """Yield (path, size) under root. Skips links and anything newer than min_age."""
    now = now or time.time()
    stack = [Path(root)]
    try:
        if is_link(os.lstat(root)):
            return
    except OSError:
        return
    while stack:
        try:
            with os.scandir(stack.pop()) as entries:
                for e in entries:
                    try:
                        info = os.lstat(e.path)
                    except OSError:
                        continue
                    if is_link(info):
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        stack.append(Path(e.path))
                    elif now - max(info.st_mtime, info.st_ctime) >= min_age:
                        yield e.path, info.st_size
        except OSError:
            continue


def clean_targets():
    """(id, title, description, [folders], minimum age in seconds, browser process)"""
    local = Path(os.environ.get("LOCALAPPDATA", ""))

    def chromium(*parts):
        base = local.joinpath(*parts, "User Data")
        return [p for name in ("Cache", "Code Cache", "GPUCache") for p in base.glob(f"*/{name}")]

    return [
        ("temp", "Temporary files", "App leftovers older than one day",
         [local / "Temp"], DAY, None),
        ("chrome", "Chrome cache", "Saved page pieces only", chromium("Google", "Chrome"),
         0, "chrome.exe"),
        ("edge", "Edge cache", "Saved page pieces only", chromium("Microsoft", "Edge"),
         0, "msedge.exe"),
        ("brave", "Brave cache", "Saved page pieces only",
         chromium("BraveSoftware", "Brave-Browser"), 0, "brave.exe"),
        ("firefox", "Firefox cache", "Saved page pieces only",
         list((local / "Mozilla" / "Firefox" / "Profiles").glob("*/cache2")), 0, "firefox.exe"),
        ("crash", "Crash reports", "Old error dumps from apps",
         [local / "CrashDumps"], DAY, None),
        ("shader", "Graphics cache", "Games rebuild this when needed",
         [local / "D3DSCache"], DAY, None),
    ]


def measure(target):
    return sum(size for folder in target[3] for _, size in junk_files(folder, target[4]))


def is_running(process):
    r = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {process}", "/NH"],
                       capture_output=True, text=True, errors="replace",
                       creationflags=NO_WINDOW)
    return process.lower() in r.stdout.lower()


def clean(target, running=is_running):
    """Delete junk for one target. Returns bytes freed, or None if its browser is open."""
    if target[5] and running(target[5]):
        return None
    freed = 0
    for folder in target[3]:
        for path, size in list(junk_files(folder, target[4])):
            try:
                os.remove(path)
                freed += size
            except OSError:
                continue  # in use: leave it
    return freed


class BinInfo(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint32), ("size", ctypes.c_int64),
                ("count", ctypes.c_int64)]


def recycle_bin_size():
    info = BinInfo()
    info.cbSize = ctypes.sizeof(info)
    ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
    return info.size


class MemoryInfo(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
        (f"n{i}", ctypes.c_uint64) for i in range(7)]


class Meter:
    """Reads how busy the processor and memory are, in percent."""

    def __init__(self):
        self.last = self._times()

    @staticmethod
    def _times():
        idle, kernel, user = (ctypes.c_uint64() for _ in range(3))
        ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
        return idle.value, kernel.value + user.value  # kernel time includes idle

    def read(self):
        now, before = self._times(), self.last
        self.last = now
        total = now[1] - before[1]
        cpu = 100 * (1 - (now[0] - before[0]) / total) if total else 0
        memory = MemoryInfo()
        memory.length = ctypes.sizeof(memory)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory))
        return max(0, min(100, cpu)), memory.load


def human(size):
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


# ----------------------------------------------------- settings and startup

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "NxvaCleaner"


def autostart_on():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, RUN_NAME)
            return True
    except OSError:
        return False


def set_autostart(on):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
        if on:
            exe = Path(sys.executable).with_name("pythonw.exe")
            exe = exe if exe.exists() else Path(sys.executable)
            winreg.SetValueEx(k, RUN_NAME, 0, winreg.REG_SZ,
                              f'"{exe}" "{Path(__file__).resolve()}" --background')
        elif autostart_on():
            winreg.DeleteValue(k, RUN_NAME)


def settings_file():
    return Path(os.environ["LOCALAPPDATA"]) / "NxvaCleaner" / "settings.json"


def load_settings():
    try:
        return json.loads(settings_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_settings(values):
    settings_file().parent.mkdir(parents=True, exist_ok=True)
    settings_file().write_text(json.dumps(values), encoding="utf-8")


# ----------------------------------------------------------------- window

BG, SIDE, CARD, LINE = "#0a0b10", "#0e0f15", "#12141c", "#20232e"
RAISED, FAINT = "#1b1e29", "#666c7e"
TEXT, DIM, MINT, AMBER, RED = "#f2f4f8", "#9298a8", "#3fd6a8", "#f2b04a", "#ff6b7d"
FONT = "Segoe UI"


def main():
    import tkinter as tk

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateEventW.restype = ctypes.c_void_p
    kernel.SetEvent.argtypes = [ctypes.c_void_p]
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    # One copy runs at a time. Opening the app again wakes up the hidden one.
    wake = kernel.CreateEventW(None, False, False, "NxvaCleaner-show-window")
    if ctypes.get_last_error() == 183:
        kernel.SetEvent(wake)
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass

    settings = load_settings()
    root = tk.Tk()
    scale = max(1.0, root.winfo_fpixels("1i") / 96)

    def px(n):
        return int(n * scale)

    root.title(APP)
    wide = min(px(1120), root.winfo_screenwidth() - px(30))
    tall = min(px(760), root.winfo_screenheight() - px(90))
    root.geometry(f"{wide}x{tall}")
    root.minsize(min(px(1000), wide), min(px(640), tall))
    root.configure(bg=BG)
    try:  # dark title bar
        root.update_idletasks()
        user32, on = ctypes.windll.user32, ctypes.c_int(1)
        user32.GetParent.restype = ctypes.c_void_p
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(user32.GetParent(ctypes.c_void_p(root.winfo_id()))), 20,
            ctypes.byref(on), 4)
    except (AttributeError, OSError):
        pass
    ui = queue.Queue()  # functions that background threads want run in the window

    def label(parent, text="", size=10, color=TEXT, bold=False, **kw):
        kw.setdefault("bg", parent["bg"])
        return tk.Label(parent, text=text, fg=color, anchor="w", justify="left",
                        font=(FONT, size, "bold" if bold else "normal"), **kw)

    def rounded(canvas, x1, y1, x2, y2, r, **kw):
        r = min(r * 1.7, (x2 - x1) / 2, (y2 - y1) / 2)
        pts = [x1+r, y1, x1+r, y1, x2-r, y1, x2-r, y1, x2, y1, x2, y1+r, x2, y1+r,
               x2, y2-r, x2, y2-r, x2, y2, x2-r, y2, x2-r, y2, x1+r, y2, x1+r, y2,
               x1, y2, x1, y2-r, x1, y2-r, x1, y1+r, x1, y1+r, x1, y1]
        return canvas.create_polygon(pts, smooth=True, **kw)

    def button(parent, text, command, kind="plain", width=170, height=38):
        fill, hover, ink = {"main": (MINT, "#66e3bd", "#08241b"),
                            "danger": ("#ff5470", "#ff7389", "#2b0610"),
                            "soft": ("#15302b", "#1d443b", MINT),
                            "plain": ("#232733", "#303647", TEXT)}[kind]
        w, h = px(width), px(height)
        c = tk.Canvas(parent, width=w, height=h, bg=parent["bg"], highlightthickness=1,
                      highlightbackground=parent["bg"], highlightcolor=MINT,
                      takefocus=1, cursor="hand2")
        shape = rounded(c, 2, 2, w - 1, h - 1, px(9), fill=fill)
        c.create_text(w // 2, h // 2, text=text, fill=ink, font=(FONT, 10, "bold"))
        c.bind("<Enter>", lambda e: c.itemconfigure(shape, fill=hover))
        c.bind("<Leave>", lambda e: c.itemconfigure(shape, fill=fill))
        c.bind("<ButtonRelease-1>", lambda e: command())
        c.bind("<Return>", lambda e: command())
        c.bind("<space>", lambda e: command())
        return c

    dialog_open = [False]

    def ask(title, body, yes="OK", no=None, danger=False):
        """Themed question box. True, False, or None when closed without choosing."""
        dialog_open[0] = True
        answer = [None]
        win = tk.Toplevel(root, bg=CARD, padx=px(26), pady=px(22))
        win.title(APP)
        win.resizable(False, False)
        win.attributes("-topmost", True)
        label(win, title, 15, bold=True, wraplength=px(430)).pack(fill="x")
        label(win, body, 10, DIM, wraplength=px(430)).pack(fill="x", pady=(px(10), px(20)))
        row = tk.Frame(win, bg=CARD)
        row.pack(fill="x")

        def pick(value):
            answer[0] = value
            win.destroy()

        button(row, yes, lambda: pick(True), "danger" if danger else "main", 180).pack(side="left")
        if no:
            button(row, no, lambda: pick(False), "plain", 180).pack(side="left", padx=px(12))
        win.update_idletasks()
        x = (win.winfo_screenwidth() - win.winfo_reqwidth()) // 2
        y = (win.winfo_screenheight() - win.winfo_reqheight()) // 3
        win.geometry(f"+{x}+{y}")
        win.grab_set()
        root.wait_window(win)
        dialog_open[0] = False
        return answer[0]

    # ---- drawing kit
    def mix(a, b, t):
        """Blend two hex colours; Tk has no transparency."""
        pa, pb = [[int(c[i:i + 2], 16) for i in (1, 3, 5)] for c in (a, b)]
        return "#" + "".join(f"{round(x + (y - x) * t):02x}" for x, y in zip(pa, pb))

    def icon(c, name, x, y, color):
        s, kw = px(1), {"fill": color, "width": px(2), "capstyle": "round", "tags": "ink"}
        for pts in {"Home": [(-7, 0, 0, -7, 7, 0), (-5, 0, -5, 7, 5, 7, 5, 0)],
                    "Downloads": [(0, -7, 0, 3), (-4, -1, 0, 3, 4, -1), (-7, 3, -7, 7, 7, 7, 7, 3)],
                    "Cleaner": [(-7, -4, 7, -4), (-3, -4, -3, -7, 3, -7, 3, -4),
                                (-5, -4, -4, 7, 4, 7, 5, -4)],
                    "Tools": [(-7, -5, 7, -5), (-7, 0, 7, 0), (-7, 5, 7, 5),
                              (-3, -7, -3, -3), (3, -2, 3, 2), (-1, 3, -1, 7)],
                    "Shield": [(0, -8, 7, -5, 6, 3, 0, 8, -6, 3, -7, -5, 0, -8),
                               (-3, 0, -1, 2, 3, -3)]}[name]:
            c.create_line(*[(x if i % 2 == 0 else y) + p * s for i, p in enumerate(pts)], **kw)

    def panel(parent, pad=18, fill=CARD, glow=False):
        """A rounded card. Returns (canvas to place, frame to fill)."""
        c = tk.Canvas(parent, bg=parent["bg"], highlightthickness=0, height=px(60))
        f = tk.Frame(c, bg=fill)
        p = px(pad)
        win = c.create_window(p, p, anchor="nw", window=f)

        def redraw(e=None):
            w, h = c.winfo_width(), c.winfo_height()
            c.delete("bg")
            if glow:
                for i, t in enumerate((0.10, 0.22, 0.40)):
                    rounded(c, i, i, w - 1 - i, h - 1 - i, px(18) - i,
                            fill=mix(parent["bg"], MINT, t), tags="bg")
                rounded(c, 3, 3, w - 4, h - 4, px(15), fill=fill, tags="bg")
            else:
                rounded(c, 1, 1, w - 2, h - 2, px(15), fill=fill, outline=LINE, tags="bg")
            c.tag_lower("bg")
            c.itemconfigure(win, width=max(1, w - 2 * p),
                            height=max(f.winfo_reqheight(), h - 2 * p))

        def fit(e=None):
            c.configure(height=f.winfo_reqheight() + 2 * p)
        f.bind("<Configure>", fit)
        c.bind("<Configure>", redraw)
        return c, f

    def card(page, **pack):
        c, f = panel(page)
        c.pack(fill="x", **pack)
        return f

    # ---- layout
    side = tk.Frame(root, bg=SIDE, width=px(216))
    side.pack(side="left", fill="y")
    side.pack_propagate(False)
    brand = tk.Frame(side, bg=SIDE)
    brand.pack(fill="x", padx=px(22), pady=(px(22), px(14)))
    label(brand, "Nxva", 22, TEXT, True).pack(side="left")
    label(brand, "Cleaner", 11, MINT).pack(side="left", padx=px(8), pady=(px(9), 0))
    body = tk.Frame(root, bg=BG)
    body.pack(side="left", fill="both", expand=True)
    pages, tabs, current = {}, {}, ["Home"]

    def show(name):
        current[0] = name
        for n, page in pages.items():
            page.pack_forget()
            tabs[n](n == name)
        pages[name].pack(fill="both", expand=True, padx=px(26), pady=px(22))

    root.show_page = show

    def add_tab(name):
        w, h = px(192), px(42)
        c = tk.Canvas(side, width=w, height=h, bg=SIDE, highlightthickness=1, cursor="hand2",
                      highlightbackground=SIDE, highlightcolor=MINT, takefocus=1)
        c.pack(padx=px(10), pady=px(1))

        def draw(active, hover=False):
            c.delete("all")
            if active or hover:
                rounded(c, 2, 2, w, h, px(11), fill=RAISED if active else CARD)
            icon(c, name, px(24), h // 2, MINT if active else DIM)
            c.create_text(px(46), h // 2, text=name, anchor="w",
                          fill=TEXT if active else DIM, font=(FONT, 11))
        for key in ("<ButtonRelease-1>", "<Return>", "<space>"):
            c.bind(key, lambda e: show(name))
        c.bind("<Enter>", lambda e: draw(current[0] == name, True))
        c.bind("<Leave>", lambda e: draw(current[0] == name))
        tabs[name], pages[name] = draw, tk.Frame(body, bg=BG)

    for group, names in (("General", ("Home", "Downloads")), ("Optimize", ("Cleaner", "Tools"))):
        label(side, group, 9, FAINT).pack(fill="x", padx=px(22), pady=(px(14), px(5)))
        for name in names:
            add_tab(name)

    user = os.environ.get("USERNAME", "there")
    who, inner = panel(side, 12, RAISED)
    who.pack(side="bottom", fill="x", padx=px(12), pady=px(14))
    face = tk.Canvas(inner, width=px(36), height=px(36), bg=RAISED, highlightthickness=0)
    rounded(face, 0, 0, px(35), px(35), px(10), fill=MINT)
    face.create_text(px(18), px(18), text=user[:1].upper(), fill="#08241b",
                     font=(FONT, 14, "bold"))
    face.pack(side="left", padx=(0, px(10)))
    label(inner, user[:14], 10, bold=True).pack(fill="x")
    side_state = label(inner, "Checking", 9, DIM)
    side_state.pack(fill="x")

    def heading(page, title, sub):
        label(page, title, 20, bold=True).pack(fill="x")
        label(page, sub, 10, DIM, wraplength=px(780)).pack(fill="x", pady=(px(2), px(16)))

    def history(page):
        c, f = panel(page, 14)
        c.pack(fill="both", expand=True)
        t = tk.Text(f, height=3, bg=CARD, fg=TEXT, relief="flat", state="disabled", bd=0,
                    font=(FONT, 10), highlightthickness=0, spacing1=px(2))
        t.pack(fill="both", expand=True)
        for tag, color in (("good", MINT), ("bad", RED), ("dim", DIM)):
            t.tag_configure(tag, foreground=color)
        return t

    def write(widget, text, tag=""):
        widget.configure(state="normal")
        widget.insert("end", time.strftime("%H:%M   "), "dim")
        widget.insert("end", text + "\n", tag)
        widget.see("end")
        widget.configure(state="disabled")

    # ---- Home
    home = pages["Home"]
    heading(home, f"Welcome back, {user}!", "Here's how your PC is doing.")
    top = tk.Frame(home, bg=BG)
    top.pack(fill="x")
    middle = tk.Frame(home, bg=BG)
    middle.pack(fill="x", pady=px(14))
    for i in range(3):
        top.columnconfigure(i, weight=1, uniform="top")
        middle.columnconfigure(i, weight=1, uniform="mid")

    def stat(col, icon_name, value, caption, action, command, glow=False):
        c, f = panel(top, 16, RAISED if glow else CARD, glow)
        c.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else px(7),
                                                      0 if col == 2 else px(7)))
        line = tk.Frame(f, bg=f["bg"])
        line.pack(fill="x")
        badge = tk.Canvas(line, width=px(32), height=px(32), bg=f["bg"], highlightthickness=0)
        rounded(badge, 0, 0, px(31), px(31), px(9), fill=mix(f["bg"], MINT, 0.18))
        icon(badge, icon_name, px(16), px(16), MINT)
        badge.pack(side="left")
        button(line, action, command, "soft", 126, 32).pack(side="right")
        big = label(f, value, 18, bold=True)
        big.pack(fill="x", pady=(px(8), 0))
        small = label(f, caption, 9, DIM)
        small.pack(fill="x")
        return big, small

    safe_big, safe_small = stat(0, "Shield", "Checking", "Protection checks", "Go strict",
                                lambda: harden(), True)
    junk_big, _ = stat(1, "Cleaner", "Not checked", "Junk you can clear", "Open cleaner",
                       lambda: show("Cleaner"))
    lock_big, _ = stat(2, "Downloads", "0 locked", "Downloads waiting for you", "View",
                       lambda: show("Downloads"))

    # Live CPU / memory graph
    graph_card, graph = panel(middle, 18)
    graph_card.grid(row=0, column=0, columnspan=2, sticky="nsew", padx=(0, px(7)))
    bar = tk.Frame(graph, bg=CARD)
    bar.pack(fill="x")
    graph_title = label(bar, "Processor", 11, bold=True)
    graph_title.pack(side="left")
    chart = tk.Canvas(graph, height=px(176), bg=CARD, highlightthickness=0)
    chart.pack(fill="both", expand=True, pady=(px(8), 0))
    meter, series, mode = Meter(), {"CPU": [], "RAM": []}, ["CPU"]

    def draw_chart(e=None):
        w, h = chart.winfo_width(), chart.winfo_height()
        chart.delete("all")
        left, right, up, low = px(40), w - px(14), px(12), h - px(24)
        for pct in (0, 25, 50, 75, 100):
            y = low - (low - up) * pct / 100
            chart.create_line(left, y, right, y, fill=LINE, dash=(2, 4))
            chart.create_text(left - px(8), y, text=f"{pct}%", anchor="e", fill=FAINT,
                              font=(FONT, 8))
        for sec in (60, 45, 30, 15, 0):
            x = right - (right - left) * sec / 60
            chart.create_text(x, h - px(8), text=f"{sec}s" if sec else "now", fill=FAINT,
                              font=(FONT, 8))
        data = series[mode[0]]
        if len(data) < 2:
            return
        pts = [(right - (right - left) * (len(data) - 1 - i) / 60,
                low - (low - up) * v / 100) for i, v in enumerate(data)]
        layers = 14
        for k in range(layers):   # fading fill under the line
            drop = (low - up) * k / layers
            edge = [n for x, y in pts for n in (x, min(low, y + drop))]
            chart.create_polygon(pts[0][0], low, *edge, pts[-1][0], low,
                                 fill=mix(CARD, MINT, 0.30 * (1 - k / layers) ** 1.4))
        flat = [n for p in pts for n in p]
        chart.create_line(*flat, fill=mix(CARD, MINT, 0.35), width=px(6), joinstyle="round")
        chart.create_line(*flat, fill=MINT, width=px(2), joinstyle="round", capstyle="round")
        x, y = pts[-1]
        for r, t in ((13, 0.14), (10, 0.28), (7, 0.55)):
            chart.create_oval(x - px(r), y - px(r), x + px(r), y + px(r), width=0,
                              fill=mix(CARD, MINT, t))
        chart.create_oval(x - px(4), y - px(4), x + px(4), y + px(4), fill="#ffffff", width=0)

    chips = {}

    def set_mode(name):
        mode[0] = name
        for n, chip in chips.items():
            chip.configure(bg=RAISED if n == name else CARD, fg=TEXT if n == name else DIM)
        value = f"  {series[name][-1]:.0f}%" if series[name] else ""
        graph_title.configure(text=("Processor" if name == "CPU" else "Memory") + value)
        draw_chart()

    for name in ("RAM", "CPU"):
        chips[name] = tk.Button(bar, text=name, relief="flat", bd=0, font=(FONT, 9, "bold"),
                                activebackground=RAISED, activeforeground=TEXT, cursor="hand2",
                                padx=px(14), pady=px(4), highlightthickness=0,
                                command=lambda n=name: set_mode(n))
        chips[name].pack(side="right", padx=(px(4), 0))
    chart.bind("<Configure>", draw_chart)

    def sample():
        for key, value in zip(("CPU", "RAM"), meter.read()):
            series[key].append(value)
            del series[key][:-61]
        if current[0] == "Home" and root.state() != "withdrawn":
            set_mode(mode[0])
            count = sum(1 for _ in guard.held.glob(f"*/*{HELD_EXT}"))
            lock_big.configure(text=f"{count} locked")
        root.after(1000, sample)

    # Protection panel
    prot_card, prot = panel(middle, 18)
    prot_card.grid(row=0, column=2, sticky="nsew", padx=(px(7), 0))
    line = tk.Frame(prot, bg=CARD)
    line.pack(fill="x", pady=(0, px(8)))
    label(line, "Protection", 12, bold=True).pack(side="left")
    chip = label(line, "Checking", 9, DIM, True)
    chip.pack(side="right")
    checks = []
    for _ in range(4):
        r = tk.Frame(prot, bg=RAISED, padx=px(12), pady=px(6))
        r.pack(fill="x", pady=px(2))
        text = label(r, "...", 9, DIM)
        text.pack(side="left")
        state = label(r, "", 9, DIM, True)
        state.pack(side="right")
        checks.append((text, state))
    row = tk.Frame(prot, bg=CARD)
    row.pack(side="bottom", fill="x", pady=(px(10), 0))
    button(row, "Quick scan", lambda: scan_pc("1", "Quick"), "main", 112, 36).pack(side="left")
    button(row, "Full scan", lambda: scan_pc("2", "Full"), "plain", 100, 36).pack(side="right")

    label(home, "Activity", 11, bold=True).pack(fill="x", pady=(0, px(6)))
    activity = history(home)

    def log(text, tag=""):
        write(activity, text, tag)

    def background(work, done):
        def run():
            try:
                value = work()
            except Exception as e:  # show the problem instead of dying silently
                message = f"Problem: {e}"
                ui.put(lambda: log(message, "bad"))
                return
            ui.put(lambda: done(value))
        threading.Thread(target=run, daemon=True).start()

    def show_status(s):
        if not s:
            for w in (chip, side_state):
                w.configure(text="Can't read Defender", fg=AMBER)
            safe_big.configure(text="Unknown")
            safe_small.configure(text="Another antivirus may be running")
            return
        rows = [(s["live"], "Live virus protection"), (s["fw"], "Firewall"),
                (s["tamper"], "Tamper protection"), (s["age"] <= 3, "Virus definitions")]
        done = sum(bool(ok) for ok, _ in rows)
        color = MINT if done == 4 else AMBER
        for (text, state), (ok, name) in zip(checks, rows):
            text.configure(text=name)
            state.configure(text="On" if ok else "Fix", fg=MINT if ok else AMBER)
        chip.configure(text="Active" if done == 4 else "Needs attention", fg=color)
        side_state.configure(text="Protected" if done == 4 else "Needs attention", fg=color)
        safe_big.configure(text=f"{done} of 4 on")

    def refresh():
        def read():
            try:
                return pc_status()
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                return None
        background(read, show_status)

    def report(results):
        if results is None:
            log("Nothing confirmed: admin permission was not given, or it failed.", "bad")
        else:
            for text, ok in results:
                log(f"{'Done' if ok else 'Failed'}: {text}", "good" if ok else "bad")
        refresh()

    def harden():
        if ask("Turn on strict protection?",
               "This changes Windows Defender and firewall settings. It may block some mods, "
               "cracked software, scripts or old devices. You can undo the strict parts in "
               "Tools.", "Turn it on", "Cancel"):
            log("Applying strict protection. Click Yes on the Windows prompt.")
            background(lambda: run_as_admin("harden"), report)

    def scan_pc(kind, name):
        exe = find_defender()
        if not exe:
            log("Defender was not found.", "bad")
            return
        log(f"{name} scan started. You can keep using your PC.")

        def done(code):
            if code == 0:
                log(f"{name} scan finished with nothing left to deal with.", "good")
            else:
                log(f"{name} scan needs attention. Open Windows Security.", "bad")
        background(lambda: subprocess.run([str(exe), "-Scan", "-ScanType", kind],
                                          capture_output=True,
                                          creationflags=NO_WINDOW).returncode, done)

    # ---- Cleaner
    page = pages["Cleaner"]
    heading(page, "Cleaner", "Clears junk only. Passwords, history, cookies and your own files "
                             "are never touched. Close a browser first to clean its cache.")
    table = card(page)
    targets = clean_targets() + [("bin", "Recycle Bin", "Empties it for good", [], 0, None)]
    picks, sizes = {}, {}
    for t in targets:
        line = tk.Frame(table, bg=CARD)
        line.pack(fill="x", pady=px(2))
        picks[t[0]] = tk.BooleanVar(value=t[0] != "bin")
        tk.Checkbutton(line, variable=picks[t[0]], text=t[1], bg=CARD, fg=TEXT, width=17,
                       anchor="w", selectcolor=RAISED, activebackground=CARD,
                       activeforeground=TEXT, highlightthickness=0, bd=0,
                       font=(FONT, 11)).pack(side="left")
        label(line, t[2], 9, DIM).pack(side="left")
        sizes[t[0]] = label(line, "not checked", 10, DIM)
        sizes[t[0]].pack(side="right")
    result = label(page, "Find junk first to see how much space you can free.", 11, DIM)
    busy = [False]

    def find_junk():
        if busy[0]:
            return
        busy[0] = True
        result.configure(text="Looking for junk...", fg=DIM)

        def done(found):
            busy[0] = False
            for key, size in found.items():
                sizes[key].configure(text=human(size), fg=TEXT if size else DIM)
            total = sum(found.values())
            junk_big.configure(text=human(total))
            result.configure(text=f"{human(total)} found. Untick anything you want to keep.",
                             fg=MINT)
        background(lambda: {t[0]: recycle_bin_size() if t[0] == "bin" else measure(t)
                            for t in targets}, done)

    def clean_now():
        chosen = [t for t in targets if picks[t[0]].get()]
        if busy[0] or not chosen:
            return
        if not ask("Delete this junk?", ", ".join(t[1] for t in chosen) +
                   "\n\nThis can't be undone.", "Delete it", "Cancel", danger=True):
            return
        busy[0] = True
        result.configure(text="Cleaning...", fg=DIM)

        def work():
            freed, skipped = 0, []
            for t in chosen:
                if t[0] == "bin":
                    before = recycle_bin_size()
                    if before:
                        ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
                    freed += before - recycle_bin_size()
                    continue
                got = clean(t)
                if got is None:
                    skipped.append(t[1])
                else:
                    freed += got
            return freed, skipped

        def done(value):
            busy[0] = False
            freed, skipped = value
            log(f"Cleaner freed {human(freed)}.", "good")
            if skipped:
                log("Skipped because the browser is open: " + ", ".join(skipped))
            find_junk()
        background(work, done)

    result.pack(fill="x", pady=px(16))
    row = tk.Frame(page, bg=BG)
    row.pack(fill="x")
    button(row, "Find junk", find_junk, "main", 150).pack(side="left")
    button(row, "Clean selected", clean_now, width=160).pack(side="left", padx=px(12))

    # ---- Downloads
    page = pages["Downloads"]
    guard = DownloadGuard(downloads_folder())
    heading(page, "Download guard", f"New files in {guard.folder} are locked and scanned, then "
                                    "you decide. Yes keeps the file, No deletes it.")
    decisions = history(page)
    later = []

    def ask_again():
        while later:
            guard.jobs.put(later.pop())

    button(page, "Ask me again about locked files", ask_again, width=270).pack(
        anchor="w", pady=(px(16), 0))

    def note(text, tag=""):
        write(decisions, text, tag)
        log(text, tag)

    def decide(item):
        name, path = item["name"], item["path"]
        try:
            if item["verdict"] == "threat":
                guard.reject(path)
                note(f"Blocked: {name}", "bad")
                ask("Threat blocked", f"{name}\n\nThe file was dangerous, so it was deleted.")
            elif item["verdict"] == "error":
                note(f"Locked, could not be scanned: {name}", "bad")
                if ask("This file could not be scanned", f"{name}\n\nIt stays locked.",
                       "Try again", "Leave it locked"):
                    guard.jobs.put(path)
                else:
                    later.append(path)
            else:
                answer = ask("Keep this download?",
                             f"{name}\n\nSize: {human(item['size'])}\n"
                             f"Publisher: {item['signer']}\nSHA-256: {item['sha'][:32]}...\n\n"
                             "No known threats found. Only say yes if you meant to download it.",
                             "Yes, keep it", "No, delete it")
                if answer is None:
                    later.append(path)
                    note(f"Still locked: {name}")
                elif answer:
                    note(f"Kept: {guard.allow(path).name}", "good")
                else:
                    guard.reject(path)
                    note(f"Deleted: {name}")
        except OSError as e:
            note(f"Problem with {name}: {e}", "bad")

    # ---- Tools
    page = pages["Tools"]
    heading(page, "Tools", "Network, startup and app settings.")

    def new_ip():
        if not ask("Ask for a new IP address?", "Your internet will drop for a few seconds.",
                   "Change it", "Cancel"):
            return
        show("Home")
        log("Asking for a new address...")

        def work():
            before = public_ip()
            outcome = run_as_admin("renew-ip")
            time.sleep(4)
            return before, outcome, public_ip()

        def done(value):
            before, outcome, after = value
            report(outcome)
            log(f"Public IP before: {before}   after: {after}")
            if before == after:
                log("Same public IP. Unplug your modem and router for 10+ minutes, then check "
                    "again.")
        background(work, done)

    def relax():
        if ask("Undo strict mode?", "Sets the strict rules back to Windows defaults. Normal "
               "antivirus and firewall protection stay on.", "Undo it", "Cancel"):
            show("Home")
            background(lambda: run_as_admin("relax"), report)

    def tool(title, text, action, command, kind="plain"):
        f = card(page, pady=(0, px(9)))
        button(f, action, command, kind, 130).pack(side="right")
        label(f, title, 11, bold=True).pack(fill="x")
        label(f, text, 9, DIM).pack(fill="x")

    tool("Change my IP", "Asks your router for a new address. No VPN.", "Change IP", new_ip)
    tool("Tamper protection", "Stops malware switching Defender off. Only you can turn it on.",
         "Open", lambda: os.startfile("windowsdefender://threatsettings"))
    tool("Startup apps", "Turn off apps that slow down your PC when it starts.",
         "Open", lambda: os.startfile("ms-settings:startupapps"))
    tool("Undo strict mode", "Use this if strict protection blocks something you need.",
         "Undo", relax)

    def really_quit():
        if ask("Quit Nxva Cleaner?", "New downloads won't be held for your OK until you open it "
               "again. Windows Defender keeps running.", "Quit", "Keep it running", danger=True):
            root.destroy()

    tool("Quit completely", "Stops the app, including in the background.", "Quit",
         really_quit, "danger")

    if not settings.get("first_run_done"):
        set_autostart(True)
        settings["first_run_done"] = True
        save_settings(settings)
        log("Start with Windows is on. You can switch it off in Tools.")
    elif autostart_on():
        set_autostart(True)  # keeps the path right if this file was moved
    auto = tk.BooleanVar(value=autostart_on())
    tk.Checkbutton(page, text="Start with Windows", variable=auto, bg=BG, fg=TEXT,
                   selectcolor=SIDE, activebackground=BG, activeforeground=TEXT, bd=0,
                   highlightthickness=0, font=(FONT, 11),
                   command=lambda: set_autostart(auto.get())).pack(anchor="w", pady=px(6))

    # ---- running
    def reveal():
        root.deiconify()
        root.lift()
        root.focus_force()

    def hide():
        if not settings.get("close_hint_shown"):
            settings["close_hint_shown"] = True
            save_settings(settings)
            ask("Still protecting you", "Nxva Cleaner keeps running in the background. Open it "
                "again any time to bring this window back. To stop it, use Quit in Tools.",
                "Got it")
        root.withdraw()

    def pump():
        try:
            while True:
                ui.get_nowait()()
        except queue.Empty:
            pass
        if kernel.WaitForSingleObject(wake, 0) == 0:
            reveal()
        root.after(200, pump)

    def pump_downloads():
        if not dialog_open[0]:
            try:
                decide(guard.events.get_nowait())
            except queue.Empty:
                pass
        root.after(300, pump_downloads)

    root.protocol("WM_DELETE_WINDOW", hide)
    show("Home")
    guard.start()
    log(f"Guarding {guard.folder}", "good")
    refresh()
    sample()
    root.after(4000, find_junk)
    pump()
    pump_downloads()
    if "--background" in sys.argv:
        root.withdraw()
    root.mainloop()


def restart_without_console():
    """A .py opens a black console window. Hand over to pythonw, which has none."""
    exe = Path(sys.executable)
    quiet = exe.with_name("pythonw.exe")
    if exe.name.lower() != "python.exe" or not quiet.exists():
        return False
    subprocess.Popen([str(quiet), str(Path(__file__).resolve()), *sys.argv[1:]],
                     creationflags=0x00000008, close_fds=True)
    return True


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("Nxva Cleaner only works on Windows 10 or 11.")
    if len(sys.argv) == 4 and sys.argv[1] == "--admin-job" and sys.argv[2] in ADMIN_JOBS:
        do_admin_job(sys.argv[2], sys.argv[3])
    elif not restart_without_console():
        main()
