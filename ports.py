#!/usr/bin/env python3
"""Herdr plugin: browse listening ports, kill the process holding one.

Run modes:
  ./ports.py            interactive TUI (what the popup pane runs)
  ./ports.py --json     machine-readable dump, no TTY needed
  ./ports.py --demo     print one static frame (UI preview)
"""

import json
import os
import pwd
import re
import select
import shutil
import signal
import subprocess
import sys
import termios
import time
import tty

# ---------------------------------------------------------------- theme ----
C = {
    "base": "1e1e2e", "mantle": "181825", "surface0": "313244",
    "surface1": "45475a", "overlay0": "6c7086", "overlay1": "7f849c",
    "text": "cdd6f4", "subtext0": "a6adc8", "subtext1": "bac2de",
    "blue": "89b4fa", "lavender": "b4befe", "teal": "94e2d5",
    "green": "a6e3a1", "yellow": "f9e2af", "peach": "fab387",
    "red": "f38ba8", "mauve": "cba6f7",
}


def _rgb(name):
    h = C[name]
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def fg(name):
    return "\x1b[38;2;%d;%d;%dm" % _rgb(name)


def bg(name):
    return "\x1b[48;2;%d;%d;%dm" % _rgb(name)


BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RESET = "\x1b[0m"
CLEAR_ATTRS = "\x1b[22;23;24;39m"


def cpu_colour(cpu):
    if cpu >= 50:
        return fg("red") + BOLD
    if cpu >= 15:
        return fg("peach")
    if cpu >= 3:
        return fg("yellow")
    return fg("overlay0")


def mem_colour(rss):
    if rss >= 2 * 1024 * 1024:
        return fg("red") + BOLD
    if rss >= 700 * 1024:
        return fg("peach")
    return fg("overlay0")


def line(segs, width, back="base"):
    """segs: list of (style, text). Pads to width with `back` background."""
    buf = [bg(back)]
    used = 0
    for style, text in segs:
        if used >= width:
            break
        text = text[: width - used]
        buf.append(CLEAR_ATTRS + bg(back) + style + text)
        used += len(text)
    buf.append(CLEAR_ATTRS + bg(back) + " " * max(0, width - used) + RESET)
    return "".join(buf)


def fit(s, w):
    s = s if s is not None else ""
    if len(s) > w - 1:
        s = s[: w - 2] + "…"
    return s.ljust(w)


# ----------------------------------------------------------------- data ----
class Port(object):
    __slots__ = ("proto", "port", "addr", "pid", "cmd", "user", "uid",
                 "label", "args", "cpu", "rss", "more")

    def __init__(self, proto, port, addr, pid, cmd, user, uid):
        self.proto, self.port, self.addr = proto, port, addr
        self.pid, self.cmd, self.user, self.uid = pid, cmd, user, uid
        self.label, self.args = cmd, ""
        self.cpu, self.rss = 0.0, 0
        self.more = 0

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}


SCAN_ERROR = None       # set when no supported tool is available


def have(cmd):
    return shutil.which(cmd) is not None


def _proc_owner(pid):
    try:
        uid = os.stat("/proc/%d" % pid).st_uid
    except OSError:
        return -1, "?"
    try:
        return uid, pwd.getpwuid(uid).pw_name
    except KeyError:
        return uid, str(uid)


def _ss(include_udp):
    """Linux without lsof: ss speaks the same facts in a different shape."""
    args = ["ss", "-tulpnH"] if include_udp else ["ss", "-tlpnH"]
    try:
        out = subprocess.run(args, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=8)
    except (OSError, subprocess.SubprocessError):
        return []
    rows = []
    for raw in out.stdout.decode("utf-8", "replace").splitlines():
        parts = raw.split()
        if len(parts) < 5:
            continue
        netid, state, local = parts[0], parts[1], parts[4]
        proto = "TCP" if netid.startswith("tcp") else "UDP"
        if proto == "TCP" and state != "LISTEN":
            continue
        host, port = _split_hostport(local)
        if port is None or not port.isdigit():
            continue
        users = re.findall(r'\("([^"]+)",pid=(\d+)', raw)
        for cmd, pid in users or [("?", "0")]:
            uid, user = _proc_owner(int(pid))
            rows.append(Port(proto, int(port), host, int(pid), cmd, user, uid))
    return rows


def _lsof(extra):
    cmd = ["lsof", "-nP", "-w", "-F", "pcuLPnT"] + extra
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=8)
    except (OSError, subprocess.SubprocessError):
        return []
    return p.stdout.decode("utf-8", "replace").splitlines()


def _split_hostport(name):
    if not name:
        return None, None
    name = name.split("->")[0]
    if ":" not in name:
        return None, None
    host, _, port = name.rpartition(":")
    host = host.strip("[]")
    return (host or "*"), port


def collect(include_udp=False):
    global SCAN_ERROR
    SCAN_ERROR = None
    if not have("lsof"):
        if have("ss"):
            found = {}
            for r in _ss(include_udp):
                found[(r.proto, r.port, r.pid)] = r
            out = sorted(found.values(), key=lambda r: (r.port, r.proto, r.pid))
            return enrich(out)
        SCAN_ERROR = "needs lsof (or ss on Linux)"
        return []

    rows = _lsof(["-iTCP", "-sTCP:LISTEN"])
    if include_udp:
        rows += _lsof(["-iUDP"])

    found = {}
    pid = cmd = user = uid = None
    cur = {}

    def flush():
        if not cur.get("n"):
            return
        host, port = _split_hostport(cur["n"])
        if port is None or not port.isdigit():
            return
        proto = cur.get("P", "TCP")
        if proto == "TCP" and cur.get("T", "") not in ("ST=LISTEN", ""):
            return
        key = (proto, int(port), pid)
        prev = found.get(key)
        addr = host
        if prev:
            addr = "*" if "*" in (prev.addr, host) else prev.addr
        found[key] = Port(proto, int(port), addr, pid, cmd, user, uid)

    for raw in rows:
        tag, val = raw[:1], raw[1:]
        if tag == "p":
            flush()
            cur = {}
            pid = int(val) if val.isdigit() else 0
        elif tag == "c":
            cmd = val
        elif tag == "L":
            user = val
        elif tag == "u":
            uid = int(val) if val.isdigit() else -1
        elif tag == "f":
            flush()
            cur = {}
        elif tag == "T":
            if val.startswith("ST="):
                cur["T"] = val
        elif tag in ("P", "n"):
            cur[tag] = val
    flush()

    out = list(found.values())
    out.sort(key=lambda r: (r.port, r.proto, r.pid))
    return enrich(out)


# Runtimes whose own name says nothing about what is running.
RUNTIMES = ("node", "bun", "deno", "python", "Python", "ruby", "java", "php",
            "beam.smp", "erl", "perl", "dotnet", "uvicorn", "gunicorn", "electron")
# Directory names too generic to identify a project on their own.
GENERIC_DIR = ("control", "dist", "build", "src", "app", "apps", "bin", "out",
               "server", "tools", "target", "current", "main", "packages",
               "Data", "Contents", "MacOS", "Resources", "work", "repo", "")
# Ancestors that are locations, never project identities.
CONTAINER_DIR = ("Users", "Library", "Application Support", "Containers",
                 "Caches", "home", "opt", "var", "usr", "tmp", "private",
                 "Documents", "Desktop", "Downloads", "src", "code", "projects")
SCRIPT_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".sh",
              ".exs", ".pl", ".php", ".jar")


def _is_runtime(cmd):
    return any(cmd == r or cmd.startswith(r) for r in RUNTIMES)


def _forgettable(name):
    if name in GENERIC_DIR:
        return True
    stripped = name.lower().replace("-", "").replace("_", "")
    if len(stripped) >= 8 and all(c in "0123456789abcdefz t" for c in stripped):
        return True                      # uuid / hex / 20260827t141541z stamps
    return False


def _project(cwd):
    parts = [p for p in cwd.split(os.sep) if p]
    home = os.path.basename(os.path.expanduser("~"))
    for _ in range(6):
        if not parts:
            return ""
        name = parts[-1]
        if name in CONTAINER_DIR or name == home:
            return ""
        if not _forgettable(name):
            return name
        parts.pop()
    return ""


def _script(args, cmd):
    """Name the thing the runtime is running, or "" when nothing looks like one.

    Argv is whitespace-split, so a path containing spaces (…/Application
    Support/…) yields junk tokens; every candidate must therefore look like a
    script by extension, by -m, or by living in a bin directory.
    """
    toks = args.split()
    take_next = False
    for tok in toks[1:]:
        if take_next:
            take_next = False
            if tok and not tok.startswith("-"):
                return os.path.basename(tok)
            continue
        if tok in ("-m", "--module"):
            take_next = True
            continue
        if tok.startswith("-"):
            continue
        base = os.path.basename(tok)
        if not base or base == cmd or base.startswith(cmd):
            continue
        if base.endswith(SCRIPT_EXT):
            return base
        if "/.bin/" in tok or "/bin/" in tok or "node_modules" in tok:
            return base
    return ""


def enrich(rows):
    pids = sorted({r.pid for r in rows})
    if not pids:
        return rows
    joined = ",".join(str(p) for p in pids)
    cwds, args = {}, {}
    if not have("lsof") and os.path.isdir("/proc"):
        for pid in pids:
            try:
                cwds[pid] = os.readlink("/proc/%d/cwd" % pid)
            except OSError:
                pass
            try:
                with open("/proc/%d/cmdline" % pid, "rb") as fh:
                    # NUL-separated, so a path containing spaces stays intact
                    argv = fh.read().split(b"\0")
                args[pid] = " ".join(a.decode("utf-8", "replace") for a in argv if a)
            except OSError:
                pass
    try:
        if not have("lsof"):
            raise OSError("no lsof")
        out = subprocess.run(["lsof", "-a", "-d", "cwd", "-w", "-p", joined, "-Fpn"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=8).stdout.decode("utf-8", "replace")
        cur = None
        for ln in out.splitlines():
            if ln[:1] == "p":
                cur = int(ln[1:]) if ln[1:].isdigit() else None
            elif ln[:1] == "n" and cur:
                cwds.setdefault(cur, ln[1:])
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        out = subprocess.run(["ps", "-o", "pid=,%cpu=,rss=,command=", "-p", joined],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=8).stdout.decode("utf-8", "replace")
        for ln in out.splitlines():
            parts = ln.strip().split(None, 3)
            if len(parts) == 4 and parts[0].isdigit():
                pid = int(parts[0])
                # /proc already gave a better argv; keep it, take the numbers
                cmdline = args.get(pid)
                cmdline = cmdline if isinstance(cmdline, str) else parts[3]
                args[pid] = (parts[1], parts[2], cmdline)
    except (OSError, subprocess.SubprocessError):
        pass

    for r in rows:
        entry = args.get(r.pid, ("0", "0", ""))
        if isinstance(entry, str):          # /proc argv, ps never answered
            entry = ("0", "0", entry)
        cpu, rss, cmdline_ = entry
        r.args = cmdline_
        try:
            r.cpu, r.rss = float(cpu), int(rss)
        except ValueError:
            r.cpu, r.rss = 0.0, 0
        if not _is_runtime(r.cmd):
            r.label = r.cmd
            continue
        project = _project(cwds.get(r.pid, ""))
        script = _script(r.args, r.cmd)
        if project and script and script.split(".")[0] != project:
            r.label = "%s · %s" % (project, script)
        else:
            r.label = project or script or r.cmd
    return rows


_CMDLINE = {}


def cmdline(pid):
    if pid not in _CMDLINE:
        try:
            p = subprocess.run(["ps", "-o", "command=", "-p", str(pid)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=3)
            _CMDLINE[pid] = p.stdout.decode("utf-8", "replace").strip()
        except (OSError, subprocess.SubprocessError):
            _CMDLINE[pid] = ""
    return _CMDLINE[pid]


def human_mem(kb):
    if kb <= 0:
        return ""
    if kb < 1024:
        return "%dK" % kb
    mb = kb / 1024.0
    if mb < 1024:
        return "%dM" % mb
    return "%.1fG" % (mb / 1024.0)


NOT_BROWSABLE = (22, 25, 53, 110, 143, 445, 548, 631, 993, 995, 1433, 1521,
                 3306, 3283, 5037, 5432, 5433, 5900, 6000, 6379, 9092, 11211,
                 27017, 50000)


def url_for(row):
    if row.proto != "TCP" or row.port in NOT_BROWSABLE:
        return ""
    if row.addr in ("*", "0.0.0.0", "::", "127.0.0.1", "::1", "localhost"):
        return "http://127.0.0.1:%d" % row.port
    return "%s:%d" % (row.addr, row.port)


def open_url(url):
    opener = "open" if sys.platform == "darwin" else "xdg-open"
    try:
        subprocess.Popen([opener, url], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
        return True
    except OSError:
        return False


def protected(row):
    return row.pid == os.getpid() or row.cmd.startswith("herdr")


def killable(row):
    me = os.getuid()
    return me == 0 or row.uid == me


# ------------------------------------------------------------------ ui -----
class App(object):
    def __init__(self):
        self.rows = []
        self.view = []
        self.sel = 0
        self.top = 0
        self.filter = ""
        self.mode = "list"          # list | filter | confirm
        self.sort = "port"          # port | cpu | mem
        self.udp = False
        self.toast = None           # (text, colour)
        self.toast_until = 0.0
        self.reload()

    # -- state ----------------------------------------------------------
    def reload(self):
        self.rows = collect(self.udp)
        self.apply_filter()

    def apply_filter(self):
        f = self.filter.lower()
        if f:
            self.view = [r for r in self.rows
                         if f in str(r.port) or f in r.cmd.lower()
                         or f in r.label.lower() or f in r.args.lower()
                         or f in (r.user or "").lower() or f in r.addr.lower()]
        else:
            self.view = list(self.rows)
        for r in self.view:
            r.more = 0
        if self.sort in ("cpu", "mem"):
            # One row per process: a hog holding three ports is one decision.
            by_pid = {}
            for r in sorted(self.view, key=lambda r: r.port):
                keep = by_pid.get(r.pid)
                if keep is None:
                    by_pid[r.pid] = r
                else:
                    keep.more += 1
            self.view = list(by_pid.values())
            key = (lambda r: (-r.cpu, r.port)) if self.sort == "cpu" else \
                  (lambda r: (-r.rss, r.port))
            self.view.sort(key=key)
        self.sel = min(self.sel, max(0, len(self.view) - 1))

    def current(self):
        return self.view[self.sel] if self.view else None

    def say(self, text, colour="subtext0", secs=4.0):
        self.toast = (text, colour)
        self.toast_until = time.time() + secs

    def kill(self, sig):
        row = self.current()
        if not row:
            return
        try:
            os.kill(row.pid, sig)
        except PermissionError:
            self.say("permission denied · pid %d is %s's" % (row.pid, row.user), "red")
        except ProcessLookupError:
            self.say("pid %d was already gone" % row.pid, "yellow")
        except OSError as err:
            self.say("kill failed: %s" % err, "red")
        else:
            name = "SIGKILL" if sig == signal.SIGKILL else "SIGTERM"
            self.say("%s → %s (pid %d) on :%d" % (name, row.label, row.pid, row.port), "green")
        time.sleep(0.25)
        self.reload()

    # -- drawing --------------------------------------------------------
    def frame(self, w, h):
        out = []
        listening = sum(1 for r in self.rows if r.proto == "TCP")
        scope = "TCP + UDP" if self.udp else "TCP listening"
        order = {"port": "by port", "cpu": "by cpu ↓", "mem": "by mem ↓"}[self.sort]
        right = "%d ports · %s · %s" % (len(self.rows), scope, order)
        if SCAN_ERROR:
            right, rcol = SCAN_ERROR, fg("red")
        elif self.toast and time.time() < self.toast_until:
            right = self.toast[0]
            rcol = fg(self.toast[1])
        else:
            rcol = fg("overlay1")
        head = [(fg("green") + BOLD, " ● "), (fg("text") + BOLD, "Open ports")]
        pad = w - 3 - len("Open ports") - len(right) - 2
        head += [("", " " * max(1, pad)), (rcol, right), ("", " ")]
        out.append(line(head, w, "mantle"))
        out.append(line([], w))

        cols = self.columns(w)
        hdr = [(fg("overlay0"), "  ")]
        for label, width in cols:
            hdr.append((fg("overlay0"), fit(label.upper(), width)))
        out.append(line(hdr, w))

        body = h - 6
        if self.sel < self.top:
            self.top = self.sel
        if self.sel >= self.top + body:
            self.top = self.sel - body + 1

        if not self.view:
            msg = "no matching ports" if self.filter else "nothing is listening"
            out.append(line([], w))
            out.append(line([(fg("overlay0"), "   " + msg)], w))
            body -= 2
            for _ in range(max(0, body)):
                out.append(line([], w))
        else:
            for i in range(body):
                idx = self.top + i
                if idx >= len(self.view):
                    out.append(line([], w))
                    continue
                out.append(self.row_line(self.view[idx], idx == self.sel, cols, w))

        out.append(line([], w))
        out.append(line(self.footer(), w, "mantle"))

        if self.mode == "confirm":
            self.overlay_confirm(out, w, h)
        return out[:h]

    def columns(self, w):
        what = 24 if w < 120 else 32
        cols = [("port", 9), ("what", what), ("cpu", 7), ("mem", 7),
                ("pid", 7), ("url", 25), ("user", 9)]
        if self.udp:
            cols.insert(1, ("proto", 5))
        used = sum(c[1] for c in cols) + 2
        if w - used > 14:
            cols.append(("command", w - used))
        return cols

    def row_line(self, r, active, cols, w):
        back = "surface0" if active else "base"
        bar = "▌" if active else " "
        segs = [(fg("blue"), bar), ("", " ")]
        vals = {
            "port": (fg("lavender") + (BOLD if active else ""),
                     "%d +%d" % (r.port, r.more) if r.more else str(r.port)),
            "proto": (fg("overlay1"), r.proto.lower()),
            "what": (fg("text") if active else fg("subtext1"), r.label),
            "runtime": (fg("overlay0"), r.cmd if r.cmd != r.label else ""),
            "pid": (fg("overlay1"), str(r.pid)),
            "cpu": (cpu_colour(r.cpu), ("%.1f" % r.cpu) if r.cpu else "·"),
            "mem": (mem_colour(r.rss), human_mem(r.rss) or "·"),
            "url": (fg("teal") if r.addr not in ("*", "0.0.0.0", "::")
                    else fg("peach"), url_for(r) or r.addr),
            "user": (fg("overlay1"), r.user or "?"),
            "command": (fg("overlay0"), r.args if active else ""),
        }
        for name, width in cols:
            style, text = vals[name]
            if name == "what" and protected(r):
                text = text + " · self"
            if name == "user" and not killable(r):
                style = fg("red")
            segs.append((style, fit(text, width)))
        return line(segs, w, back)

    def footer(self):
        if self.mode == "filter":
            return [(fg("mauve"), "  /"), (fg("text"), self.filter),
                    (fg("blue") + BOLD, "█"),
                    (fg("overlay0"), "   enter accept   esc clear")]
        keys = [("↑↓/jk", "move"), ("enter", "open"), ("x", "kill"),
                ("s", "sort"), ("/", "filter"), ("u", "udp"), ("q", "quit")]
        segs = [("", "  ")]
        for key, label in keys:
            segs += [(fg("blue") + BOLD, key), ("", " "),
                     (fg("overlay1"), label), ("", "   ")]
        return segs

    def overlay_confirm(self, out, w, h):
        r = self.current()
        if not r:
            return
        bw = min(w - 8, 62)
        x = (w - bw) // 2
        cmdtxt = r.args or r.cmd
        warn = protected(r)
        rows = [
            ("t", ""),
            ("c", (fg("red") + BOLD, "Kill "), (fg("text") + BOLD, r.label),
             (fg("overlay1"), "  pid %d · :%d · %.1f%% cpu · %s" %
              (r.pid, r.port, r.cpu, human_mem(r.rss) or "?"))),
            ("c", (fg("overlay0"), fit(cmdtxt, bw - 6).rstrip())),
            ("c", ("", "")),
        ]
        if warn:
            rows.append(("c", (fg("yellow"), "⚠ this is Herdr itself")))
        rows += [
            ("c", (fg("green") + BOLD, "enter"), (fg("subtext0"), "   SIGTERM, ask it to stop")),
            ("c", (fg("red") + BOLD, "K    "), (fg("subtext0"), "   SIGKILL, force")),
            ("c", (fg("overlay1") + BOLD, "esc  "), (fg("subtext0"), "   cancel")),
            ("b", ""),
        ]
        top = max(2, (h - len(rows)) // 2)
        for i, spec in enumerate(rows):
            y = top + i
            if y >= h - 1:
                break
            kind = spec[0]
            if kind == "t":
                inner = [(fg("surface1"), "┌" + "─" * (bw - 2) + "┐")]
            elif kind == "b":
                inner = [(fg("surface1"), "└" + "─" * (bw - 2) + "┘")]
            else:
                inner = [(fg("surface1"), "│"), ("", " ")]
                used = 2
                for style, text in spec[1:]:
                    inner.append((style, text))
                    used += len(text)
                inner.append(("", " " * max(0, bw - used - 1)))
                inner.append((fg("surface1"), "│"))
            segs = [("", " " * x)] + inner
            out[y] = line(segs, w, "base")


# ---------------------------------------------------------------- input ----
CSI_KEYS = {"[A": "up", "[B": "down", "[C": "right", "[D": "left",
            "[5~": "pgup", "[6~": "pgdn", "[H": "home", "[F": "end",
            "[1~": "home", "[4~": "end", "OA": "up", "OB": "down"}
SGR_MOUSE = re.compile(r"\[<(\d+);(\d+);(\d+)([Mm])")


def parse_escape(seq):
    """Name an escape sequence, or None when it is one we do not act on.

    Anything unrecognised must be dropped, not treated as a bare Esc: a mouse
    wheel or a bracketed paste would otherwise read as a keypress.
    """
    s = seq.decode("latin-1")
    m = SGR_MOUSE.match(s)
    if m:
        button = int(m.group(1))
        if button == 64:
            return "wheelup"
        if button == 65:
            return "wheeldown"
        return None
    for prefix, name in CSI_KEYS.items():
        if s.startswith(prefix):
            return name
    return None


def read_key(fd, timeout):
    try:
        ready, _, _ = select.select([fd], [], [], timeout)
    except select.error:
        return None
    if not ready:
        return None
    ch = os.read(fd, 1)
    if not ch:
        return "q"
    if ch == b"\x1b":
        seq = b""
        while len(seq) < 64:
            ready, _, _ = select.select([fd], [], [], 0.02)
            if not ready:
                break
            chunk = os.read(fd, 32)
            if not chunk:
                break
            seq += chunk
        if not seq:
            return "esc"
        return parse_escape(seq)
    if ch in (b"\r", b"\n"):
        return "enter"
    if ch in (b"\x7f", b"\x08"):
        return "backspace"
    if ch == b"\x03":
        return "q"
    return ch.decode("utf-8", "replace")


def run():
    if not sys.stdin.isatty():
        sys.stderr.write("ports: needs a terminal — try --json or --demo\n")
        return 1
    fd = sys.stdin.fileno()
    app = App()
    old = termios.tcgetattr(fd)
    sys.stdout.write("\x1b[?1049h\x1b[?25l")
    try:
        tty.setraw(fd)
        last = 0.0
        while True:
            w, h = os.get_terminal_size()
            buf = ["\x1b[H"]
            for i, ln in enumerate(app.frame(w, h)):
                buf.append("\x1b[%d;1H" % (i + 1))
                buf.append(ln)
            sys.stdout.write("".join(buf))
            sys.stdout.flush()

            key = read_key(fd, 1.0)
            now = time.time()
            if key is None:
                if now - last > 4.0 and app.mode == "list":
                    last = now
                    app.reload()
                continue

            if app.mode == "filter":
                if key == "enter":
                    app.mode = "list"
                elif key == "esc":
                    app.filter = ""
                    app.mode = "list"
                    app.apply_filter()
                elif key == "backspace":
                    app.filter = app.filter[:-1]
                    app.apply_filter()
                elif len(key) == 1 and key.isprintable():
                    app.filter += key
                    app.apply_filter()
                continue

            if app.mode == "confirm":
                if key in ("enter", "y"):
                    app.mode = "list"
                    app.kill(signal.SIGTERM)
                elif key == "K":
                    app.mode = "list"
                    app.kill(signal.SIGKILL)
                elif key in ("esc", "n", "q"):
                    app.mode = "list"
                continue

            if key == "q":
                break
            elif key == "esc":
                if app.filter:
                    app.filter = ""
                    app.apply_filter()
                else:
                    app.say("press q to close", "overlay1", 2.0)
            elif key in ("down", "j"):
                app.sel = min(app.sel + 1, max(0, len(app.view) - 1))
            elif key in ("up", "k"):
                app.sel = max(app.sel - 1, 0)
            elif key == "wheeldown":
                app.sel = min(app.sel + 3, max(0, len(app.view) - 1))
            elif key == "wheelup":
                app.sel = max(app.sel - 3, 0)
            elif key == "pgdn":
                app.sel = min(app.sel + 10, max(0, len(app.view) - 1))
            elif key == "pgup":
                app.sel = max(app.sel - 10, 0)
            elif key in ("g", "home"):
                app.sel = 0
            elif key in ("G", "end"):
                app.sel = max(0, len(app.view) - 1)
            elif key == "r":
                app.reload()
                app.say("reloaded", "subtext0", 1.5)
            elif key == "u":
                app.udp = not app.udp
                app.reload()
            elif key == "/":
                app.mode = "filter"
            elif key in ("enter", "o"):
                row = app.current()
                if row:
                    url = url_for(row)
                    if url.startswith("http") and open_url(url):
                        app.say("opened %s" % url, "blue", 2.5)
                    else:
                        app.say("nothing to open on :%d" % row.port, "overlay1", 2.0)
            elif key in ("x", "d"):
                if app.current():
                    app.mode = "confirm"
            elif key == "s":
                app.sort = {"port": "cpu", "cpu": "mem", "mem": "port"}[app.sort]
                app.apply_filter()
                app.sel = 0
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        sys.stdout.write("\x1b[?25h\x1b[?1049l")
        sys.stdout.flush()


def demo(confirm=False, sort="port"):
    app = App()
    app.sort = sort
    app.apply_filter()
    if confirm:
        app.mode = "confirm"
    try:
        w, h = os.get_terminal_size()
        w, h = min(w, 110), min(h, 26)
    except OSError:
        w, h = 100, 24
    sys.stdout.write("\n".join(app.frame(w, h)) + "\n")


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "--json":
        rows = collect("--udp" in sys.argv)
        if SCAN_ERROR:
            sys.stderr.write("ports: %s\n" % SCAN_ERROR)
        print(json.dumps([r.as_dict() for r in rows], indent=2))
    elif arg == "--demo":
        order = ([a for a in sys.argv if a in ("cpu", "mem", "port")] or ["port"])[0]
        demo("confirm" in sys.argv, order)
    else:
        sys.exit(run() or 0)
