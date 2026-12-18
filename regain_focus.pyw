"""
Regain Focus - a Regain/Rewise-style focus timer for Windows.

* Timer presets + custom minutes
* Strict mode (no Stop button, window cannot be closed until 00:00)
* Editable website blocklist (hosts file, tagged #REGAIN_BLOCK, ipconfig /flushdns)
* Editable app blocklist (taskkill /F /IM)
* Auto-recovery: blocks are removed when the timer ends, when the app is
  reopened after the timer expired, and by a SYSTEM scheduled task that runs
  every 2 minutes during a session (so a reboot or a killed app can never leave
  your internet blocked).

Modes:
    regain_focus.pyw              normal GUI (auto-requests Administrator)
    regain_focus.pyw --cleanup    remove expired blocks (used by the scheduled task)
    regain_focus.pyw --unblock    EMERGENCY: remove all blocks immediately, ignoring the timer

Standard library only. Python 3.8+ for Windows (with tcl/tk, the default installer option).
"""

import csv
import ctypes
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time

TAG = "#REGAIN_BLOCK"
HOSTS = r"C:\Windows\System32\drivers\etc\hosts"
DATA_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "RegainFocus")
STATE_FILE = os.path.join(DATA_DIR, "state.json")
HOSTS_BACKUP = os.path.join(DATA_DIR, "hosts.backup")
TASK_NAME = "RegainFocusRecovery"
NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW

DEFAULT_SITES = [
    "youtube.com", "m.youtube.com", "instagram.com", "facebook.com", "x.com",
    "twitter.com", "reddit.com", "tiktok.com", "netflix.com", "twitch.tv",
]
DEFAULT_APPS = ["Discord.exe", "Steam.exe", "Telegram.exe", "WhatsApp.exe"]

# ----------------------------------------------------------------------------
# Low-level helpers (no GUI)
# ----------------------------------------------------------------------------


def run(cmd):
    return subprocess.run(
        cmd, capture_output=True, text=True, errors="replace",
        creationflags=NO_WINDOW,
    )


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def script_path():
    return os.path.abspath(sys.argv[0])


def pythonw_exe():
    exe = sys.executable
    folder, base = os.path.split(exe)
    if base.lower() == "python.exe":
        cand = os.path.join(folder, "pythonw.exe")
        if os.path.exists(cand):
            return cand
    return exe


def relaunch_as_admin():
    params = " ".join('"%s"' % a for a in [script_path()] + sys.argv[1:])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", pythonw_exe(), params, None, 1)
    if rc <= 32:
        ctypes.windll.user32.MessageBoxW(
            0, "Regain Focus needs Administrator permission to edit the hosts file.\n"
               "Please accept the Windows prompt.", "Regain Focus", 0x10)


def load_state():
    st = {"sites": list(DEFAULT_SITES), "apps": list(DEFAULT_APPS), "session": None}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d.get("sites"), list):
            st["sites"] = [s for s in d["sites"] if isinstance(s, str)]
        if isinstance(d.get("apps"), list):
            st["apps"] = [a for a in d["apps"] if isinstance(a, str)]
        s = d.get("session")
        if isinstance(s, dict) and "end" in s:
            end = float(s["end"])
            st["session"] = {
                "end": end,
                "total": float(s.get("total", 60)),
                "strict": bool(s.get("strict", False)),
            }
    except Exception:
        pass
    return st


def save_state(st):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=2)
    os.replace(tmp, STATE_FILE)


# --- hosts file -------------------------------------------------------------

def read_hosts():
    with open(HOSTS, "rb") as f:
        return f.read().decode("latin-1")  # byte-exact round trip


def write_hosts(text):
    try:
        os.chmod(HOSTS, stat.S_IREAD | stat.S_IWRITE)  # clear read-only flag if set
    except Exception:
        pass
    with open(HOSTS, "wb") as f:
        f.write(text.encode("latin-1"))


def strip_tagged(text):
    kept = [ln for ln in text.splitlines() if TAG not in ln]
    return ("\r\n".join(kept) + "\r\n") if kept else ""


def build_lines(sites):
    lines = []
    for d in sites:
        for host in (d, "www." + d):
            lines.append("0.0.0.0 %s %s" % (host, TAG))
            lines.append("::1 %s %s" % (host, TAG))
    return lines


def flush_dns():
    run(["ipconfig", "/flushdns"])


def hosts_has_block():
    return TAG in read_hosts()


def block_intact(sites):
    have = {ln.strip() for ln in read_hosts().splitlines()}
    return all(l in have for l in build_lines(sites))


def block_sites(sites):
    text = read_hosts()
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        if not os.path.exists(HOSTS_BACKUP):
            with open(HOSTS_BACKUP, "wb") as f:
                f.write(strip_tagged(text).encode("latin-1"))
    except Exception:
        pass
    text = strip_tagged(text)
    if sites:
        if text and not text.endswith("\n"):
            text += "\r\n"
        text += "\r\n".join(build_lines(sites)) + "\r\n"
    write_hosts(text)
    flush_dns()


def unblock_sites():
    text = read_hosts()
    if TAG in text:
        write_hosts(strip_tagged(text))
    flush_dns()


# --- input validation -------------------------------------------------------

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_APP_RE = re.compile(r"^[\w .()\-]{1,100}\.exe$", re.IGNORECASE)


def normalize_site(raw):
    s = raw.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    s = re.split(r"[/?#]", s)[0].split(":")[0]
    if s.startswith("www."):
        s = s[4:]
    return s if _DOMAIN_RE.match(s) else None


def normalize_app(raw):
    a = raw.strip().strip('"').strip("'")
    if a and "." not in a:
        a += ".exe"
    return a if _APP_RE.match(a) else None


# --- app killing ------------------------------------------------------------

def kill_apps(apps):
    if not apps:
        return
    r = run(["tasklist", "/FO", "CSV", "/NH"])
    running = {row[0].lower() for row in csv.reader(io.StringIO(r.stdout)) if row}
    for a in apps:
        if a.lower() in running:
            run(["taskkill", "/F", "/IM", a])


# --- recovery task ----------------------------------------------------------

def register_recovery_task():
    tr = '"%s" "%s" --cleanup' % (pythonw_exe(), script_path())
    run(["schtasks", "/Create", "/F", "/TN", TASK_NAME, "/SC", "MINUTE", "/MO", "2",
         "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", tr])


def remove_recovery_task():
    run(["schtasks", "/Delete", "/F", "/TN", TASK_NAME])


def cleanup_if_expired():
    """Used by the scheduled task: remove blocks only if the session is over."""
    st = load_state()
    s = st.get("session")
    if s and s["end"] > time.time():
        return False
    try:
        if hosts_has_block():
            unblock_sites()
    except Exception:
        return False
    st["session"] = None
    try:
        save_state(st)
    except Exception:
        pass
    remove_recovery_task()
    return True


def force_unblock():
    st = load_state()
    st["session"] = None
    try:
        save_state(st)
    except Exception:
        pass
    unblock_sites()
    remove_recovery_task()


# ----------------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------------

BG = "#0f1115"
CARD = "#181b22"
FIELD = "#232733"
FG = "#e8eaed"
MUTED = "#8b93a1"
ACCENT = "#5b8cff"
ACCENT_H = "#4a78e6"
DANGER = "#ef5350"
GOOD = "#4caf7d"
TRACK = "#262b36"


def fmt_time(seconds):
    seconds = max(0, int(seconds + 0.999))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return ("%d:%02d:%02d" % (h, m, s)) if h else ("%02d:%02d" % (m, s))


class App:
    def __init__(self, root, tk, messagebox, state):
        self.tk = tk
        self.mb = messagebox
        self.root = root
        self.state = state
        self.running = False
        self.stop_evt = threading.Event()
        self.enforcer = None
        self.locked_widgets = []
        self.strict_var = tk.BooleanVar(value=False)

        root.title("Regain Focus")
        root.configure(bg=BG)
        root.geometry("1000x700")
        root.minsize(940, 660)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        self.build_ui()
        self.recover()
        self.tick()

    # ---- UI construction ---------------------------------------------------
    def mkbtn(self, parent, text, cmd, bg=ACCENT, **kw):
        tk = self.tk
        b = tk.Button(parent, text=text, command=cmd, bg=bg, fg="white",
                      activebackground=ACCENT_H if bg == ACCENT else bg,
                      activeforeground="white", disabledforeground="#6b7280",
                      relief="flat", bd=0, cursor="hand2",
                      font=("Segoe UI", 11, "bold"), padx=12, pady=10, **kw)
        return b

    def mkentry(self, parent, width=24):
        return self.tk.Entry(parent, bg=FIELD, fg=FG, insertbackground=FG, relief="flat",
                             disabledbackground=FIELD, disabledforeground=MUTED,
                             font=("Segoe UI", 11), width=width)

    def build_ui(self):
        tk = self.tk
        left = tk.Frame(self.root, bg=BG)
        left.pack(side="left", fill="both", expand=True, padx=(28, 14), pady=24)
        right = tk.Frame(self.root, bg=BG)
        right.pack(side="right", fill="y", padx=(14, 28), pady=24)

        tk.Label(left, text="REGAIN FOCUS", bg=BG, fg=FG,
                 font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(left, text="Block distractions. Finish what matters.", bg=BG, fg=MUTED,
                 font=("Segoe UI", 10)).pack(anchor="w", pady=(0, 10))

        self.canvas = tk.Canvas(left, width=300, height=300, bg=BG, highlightthickness=0)
        self.canvas.pack(pady=4)
        self.canvas.create_oval(20, 20, 280, 280, outline=TRACK, width=14)
        self.arc = self.canvas.create_arc(20, 20, 280, 280, start=90, extent=-1, style="arc",
                                          outline=ACCENT, width=14, state="hidden")
        self.time_text = self.canvas.create_text(150, 140, text="00:00", fill=FG,
                                                 font=("Segoe UI", 44, "bold"))
        self.status_text = self.canvas.create_text(150, 192, text="Ready to focus", fill=MUTED,
                                                   font=("Segoe UI", 11))

        presets = tk.Frame(left, bg=BG)
        presets.pack(fill="x", pady=(10, 6))
        self.start_btns = []
        for label, mins in (("3-Min Test", 3), ("25-Min Pomodoro", 25), ("60-Min Deep Study", 60)):
            b = self.mkbtn(presets, label, lambda m=mins: self.start_session(m))
            b.pack(side="left", expand=True, fill="x", padx=4)
            self.start_btns.append(b)

        custom = tk.Frame(left, bg=BG)
        custom.pack(fill="x", pady=6)
        tk.Label(custom, text="Custom minutes:", bg=BG, fg=FG,
                 font=("Segoe UI", 11)).pack(side="left", padx=(4, 8))
        self.custom_entry = self.mkentry(custom, width=8)
        self.custom_entry.insert(0, "45")
        self.custom_entry.pack(side="left", ipady=6)
        b = self.mkbtn(custom, "Start Custom", self.start_custom)
        b.pack(side="left", padx=8)
        self.start_btns.append(b)

        self.strict_chk = tk.Checkbutton(
            left, text="Strict mode (no Stop button, app can't be closed until 00:00)",
            variable=self.strict_var, bg=BG, fg=FG, selectcolor=CARD, activebackground=BG,
            activeforeground=FG, disabledforeground=MUTED, font=("Segoe UI", 10))
        self.strict_chk.pack(anchor="w", pady=(10, 4), padx=4)

        self.stop_holder = tk.Frame(left, bg=BG, height=54)
        self.stop_holder.pack(fill="x", pady=6)
        self.stop_holder.pack_propagate(False)
        self.stop_btn = self.mkbtn(self.stop_holder, "Stop / Unlock", self.stop_session, bg=DANGER)

        self.note = tk.Label(left, text="", bg=BG, fg=MUTED, font=("Segoe UI", 9),
                             justify="left", wraplength=430)
        self.note.pack(anchor="w", pady=(4, 0))
        self.note.config(text="Tip: restart your browser after a session starts so cached "
                              "pages don't slip through. Turn off 'Secure DNS' in your "
                              "browser if a site is still reachable.")

        # Blocklists
        self.sites_lb, self.sites_entry = self.make_list(
            right, "Blocked websites", "sites", "e.g. youtube.com", self.add_site, self.remove_site)
        self.apps_lb, self.apps_entry = self.make_list(
            right, "Blocked apps (closed automatically)", "apps", "e.g. Discord.exe",
            self.add_app, self.remove_app)

        self.locked_widgets = self.start_btns + [
            self.custom_entry, self.strict_chk,
            self.sites_lb, self.sites_entry, self.apps_lb, self.apps_entry,
        ] + self.list_buttons

    list_buttons = []

    def make_list(self, parent, title, key, hint, add_cb, rem_cb):
        tk = self.tk
        card = tk.Frame(parent, bg=CARD, padx=14, pady=12)
        card.pack(fill="both", expand=True, pady=(0, 14))
        tk.Label(card, text=title, bg=CARD, fg=FG, font=("Segoe UI", 12, "bold")).pack(anchor="w")
        tk.Label(card, text=hint, bg=CARD, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 6))
        box = tk.Frame(card, bg=CARD)
        box.pack(fill="both", expand=True)
        sb = tk.Scrollbar(box)
        sb.pack(side="right", fill="y")
        lb = tk.Listbox(box, bg=FIELD, fg=FG, selectbackground=ACCENT, relief="flat",
                        highlightthickness=0, font=("Segoe UI", 10), height=8, width=36,
                        activestyle="none", yscrollcommand=sb.set, exportselection=False,
                        disabledforeground=MUTED)
        lb.pack(side="left", fill="both", expand=True)
        sb.config(command=lb.yview)
        row = tk.Frame(card, bg=CARD)
        row.pack(fill="x", pady=(8, 0))
        ent = self.mkentry(row, width=18)
        ent.pack(side="left", fill="x", expand=True, ipady=6)
        ent.bind("<Return>", lambda e: add_cb())
        add_b = self.mkbtn(row, "Add", add_cb)
        add_b.pack(side="left", padx=(6, 0))
        rem_b = self.mkbtn(row, "Remove", rem_cb, bg="#3a3f4d")
        rem_b.pack(side="left", padx=(6, 0))
        self.list_buttons = list(self.list_buttons) + [add_b, rem_b]
        self.refresh_list(lb, key)
        return lb, ent

    def refresh_list(self, lb, key):
        lb.delete(0, "end")
        for item in self.state[key]:
            lb.insert("end", item)

    # ---- blocklist editing -------------------------------------------------
    def add_site(self):
        n = normalize_site(self.sites_entry.get())
        if not n:
            self.mb.showerror("Invalid website", "Enter a domain such as youtube.com", parent=self.root)
            return
        if n not in self.state["sites"]:
            self.state["sites"].append(n)
            save_state(self.state)
            self.refresh_list(self.sites_lb, "sites")
        self.sites_entry.delete(0, "end")

    def remove_site(self):
        sel = self.sites_lb.curselection()
        if sel:
            del self.state["sites"][sel[0]]
            save_state(self.state)
            self.refresh_list(self.sites_lb, "sites")

    def add_app(self):
        n = normalize_app(self.apps_entry.get())
        if not n:
            self.mb.showerror("Invalid app", "Enter a process name such as Discord.exe", parent=self.root)
            return
        if n.lower() not in [a.lower() for a in self.state["apps"]]:
            self.state["apps"].append(n)
            save_state(self.state)
            self.refresh_list(self.apps_lb, "apps")
        self.apps_entry.delete(0, "end")

    def remove_app(self):
        sel = self.apps_lb.curselection()
        if sel:
            del self.state["apps"][sel[0]]
            save_state(self.state)
            self.refresh_list(self.apps_lb, "apps")

    # ---- session control ---------------------------------------------------
    def start_custom(self):
        try:
            m = int(self.custom_entry.get().strip())
            if not 1 <= m <= 720:
                raise ValueError
        except ValueError:
            self.mb.showerror("Invalid minutes", "Enter a whole number from 1 to 720.", parent=self.root)
            return
        self.start_session(m)

    def start_session(self, minutes):
        if self.running:
            return
        if not self.state["sites"] and not self.state["apps"]:
            if not self.mb.askyesno("Nothing to block",
                                    "Both blocklists are empty. Start the timer anyway?",
                                    parent=self.root):
                return
        strict = self.strict_var.get()
        if strict and not self.mb.askyesno(
                "Strict mode",
                "Strict mode locks you in for %d minute(s).\nThere will be no Stop button and "
                "the app can't be closed until the timer reaches 00:00.\n\nStart?" % minutes,
                parent=self.root):
            return
        total = minutes * 60
        self.state["session"] = {"end": time.time() + total, "total": total, "strict": strict}
        try:
            save_state(self.state)
            block_sites(self.state["sites"])
        except Exception as e:
            try:
                unblock_sites()
            except Exception:
                pass
            self.state["session"] = None
            try:
                save_state(self.state)
            except Exception:
                pass
            self.mb.showerror("Could not start",
                              "Failed to update the hosts file:\n%s\n\nRun as Administrator and "
                              "check that antivirus isn't protecting the hosts file." % e,
                              parent=self.root)
            return
        register_recovery_task()
        self.enter_running()

    def enter_running(self):
        s = self.state["session"]
        self.running = True
        for w in self.locked_widgets:
            try:
                w.config(state="disabled")
            except Exception:
                pass
        self.canvas.itemconfig(self.arc, state="normal", outline=ACCENT)
        if s["strict"]:
            self.stop_btn.pack_forget()
            self.canvas.itemconfig(self.status_text, text="STRICT MODE - locked in")
        else:
            self.stop_btn.pack(fill="both", expand=True)
            self.canvas.itemconfig(self.status_text, text="Focusing...")
        self.stop_evt = threading.Event()
        self.enforcer = threading.Thread(target=self.enforce_loop, args=(self.stop_evt,), daemon=True)
        self.enforcer.start()

    def enforce_loop(self, stop_evt):
        last_check = 0.0
        while not stop_evt.is_set():
            try:
                kill_apps(list(self.state["apps"]))
                now = time.time()
                if now - last_check > 10:
                    last_check = now
                    if not stop_evt.is_set() and not block_intact(self.state["sites"]):
                        block_sites(self.state["sites"])
            except Exception:
                pass
            stop_evt.wait(2)

    def stop_session(self):
        if not self.running:
            return
        s = self.state["session"]
        if s and s["strict"]:
            return
        if self.mb.askyesno("Stop session", "End the focus session early and unblock everything?",
                            parent=self.root):
            self.finish(completed=False)

    def finish(self, completed):
        self.running = False
        self.stop_evt.set()
        if self.enforcer:
            self.enforcer.join(timeout=4)
        err = None
        try:
            unblock_sites()
        except Exception as e:
            err = e
        self.state["session"] = None
        try:
            save_state(self.state)
        except Exception:
            pass
        remove_recovery_task()

        for w in self.locked_widgets:
            try:
                w.config(state="normal")
            except Exception:
                pass
        self.stop_btn.pack_forget()
        self.canvas.itemconfig(self.arc, state="hidden")
        self.canvas.itemconfig(self.time_text, text="00:00")
        self.canvas.itemconfig(self.status_text,
                               text="Session complete!" if completed else "Session stopped")
        if err:
            self.mb.showerror("Unblock problem",
                              "Could not clean the hosts file:\n%s\n\nRun:  regain_focus.pyw --unblock "
                              "(as Administrator) to remove all blocks." % err, parent=self.root)
        elif completed:
            self.mb.showinfo("Focus complete", "Nice work! Sites are unblocked and DNS was flushed.",
                             parent=self.root)

    def recover(self):
        """On startup: resume a live session, or clean up an expired/orphaned one."""
        s = self.state.get("session")
        if s and s["end"] > time.time():
            try:
                block_sites(self.state["sites"])
            except Exception as e:
                self.mb.showerror("Resume problem", "Could not re-apply blocks:\n%s" % e, parent=self.root)
            register_recovery_task()
            self.enter_running()
            return
        orphan = False
        try:
            orphan = hosts_has_block()
        except Exception:
            pass
        if s or orphan:
            try:
                unblock_sites()
            except Exception as e:
                self.mb.showerror("Cleanup problem", "Could not clean the hosts file:\n%s" % e,
                                  parent=self.root)
            self.state["session"] = None
            try:
                save_state(self.state)
            except Exception:
                pass
            remove_recovery_task()
            if s:
                self.mb.showinfo("Welcome back",
                                 "Your previous session ended while the app was closed. "
                                 "Website blocks were removed and DNS was flushed.", parent=self.root)

    # ---- periodic UI update ------------------------------------------------
    def tick(self):
        if self.running:
            s = self.state["session"]
            remaining = s["end"] - time.time()
            if remaining <= 0:
                self.finish(completed=True)
            else:
                frac = remaining / max(1.0, s["total"])
                self.canvas.itemconfig(self.arc, extent=-max(0.01, 359.99 * frac))
                self.canvas.itemconfig(self.time_text, text=fmt_time(remaining))
        self.root.after(250, self.tick)

    def on_close(self):
        if self.running:
            s = self.state["session"]
            if s and s["strict"]:
                self.mb.showwarning("Strict mode",
                                    "Strict mode is on. You can close the app when the timer hits 00:00.",
                                    parent=self.root)
                return
            if not self.mb.askyesno("Quit", "A session is running. Stop it, unblock everything and quit?",
                                    parent=self.root):
                return
            self.finish(completed=False)
        self.root.destroy()


def main():
    args = sys.argv[1:]
    if "--cleanup" in args:
        cleanup_if_expired()
        return
    if not is_admin():
        relaunch_as_admin()
        return
    if "--unblock" in args:
        try:
            force_unblock()
            msg = "All Regain blocks removed and DNS flushed."
        except Exception as e:
            msg = "Unblock failed: %s" % e
        ctypes.windll.user32.MessageBoxW(0, msg, "Regain Focus", 0x40)
        return

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    lock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        lock.bind(("127.0.0.1", 47653))
    except OSError:
        ctypes.windll.user32.MessageBoxW(0, "Regain Focus is already running.", "Regain Focus", 0x40)
        return

    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    App(root, tk, messagebox, load_state())
    root.mainloop()


if __name__ == "__main__":
    main()