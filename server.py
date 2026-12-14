#!/usr/bin/env python3
# Copyright (c) 2026 Ruhollah Majdoddin
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""gecko-gdb-mcp: C++ hooks in a live Firefox. An MCP server over gdb, stdio.

Run:  uv run --project <this dir> server.py

Five tools: attach, hook, unhook, command, docs. One gdb holds every
attached Firefox process as an inferior, non-stop; gdbkit.py, sourced at
attach, arms the hooks, runs the commands and writes the record log.
Firefox is launched by ffmcp, from a build with symbols and with
security.sandbox.content.level at 0.
"""
import functools
import glob
import inspect
import json
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

KIT_DIR = Path(__file__).resolve().parent
GDBKIT = KIT_DIR / "gdbkit.py"

# Signals Firefox raises in normal operation: never stop, one transcript
# line each, always delivered. A signal hook turns stop on while armed.
NOSTOP = ["SIGSEGV", "SIGBUS", "SIGSYS", "SIGPIPE"]
DIRECT_CALL_TIMEOUT_S = 10   # a call inside an action that never returns
ATTACH_TIMEOUT_S = 240       # gdb reads libxul's DWARF on the first attach
REPLY_TIMEOUT_S = int(os.environ.get("CPPKIT_REPLY_TIMEOUT", "400"))  # a signature resolves for minutes
INTERRUPT_GRACE_S = 15       # after SIGINT to a gdb still resolving

server = MCPServer("gecko-gdb-mcp")


class KitError(ToolError):
    """Reaches the agent as the tool's error text."""


def _thread_states(pid):
    """Thread state letters of a process; 't' is stopped under ptrace."""
    out = {}
    for p in glob.glob("/proc/%d/task/*/stat" % pid):
        try:
            with open(p) as f:
                s = f.read()
            st = s[s.rindex(")") + 2]
        except (OSError, ValueError, IndexError):
            continue
        out[st] = out.get(st, 0) + 1
    return out


class Gdb:
    """One gdb, spawned at attach, driven over stdin; gdbkit over a socket."""

    def __init__(self, pids, record_log, gdb_log):
        self.pids = list(pids)
        self.record_log = record_log
        self.gdb_log = gdb_log
        self.inferiors = []          # [{"inferior": n, "pid": pid, "attach_s": s}]
        self.sock_dir = tempfile.mkdtemp(prefix="cpp-kit-")
        self.sock_path = os.path.join(self.sock_dir, "gdb.sock")
        self.lock = threading.Lock()
        self.pending = {}            # reply id -> Queue, while a request waits
        self.next_id = 0
        self.next_cmd = 0
        self.proc = None
        self.sock = None
        self.log = None

    # -- transport
    def send(self, cmd):
        self.proc.stdin.write((cmd + "\n").encode())
        self.proc.stdin.flush()

    def _log_text(self):
        try:
            with open(self.gdb_log, "r", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def wait_marker(self, marker, limit):
        end = time.time() + limit
        while time.time() < end:
            if self.proc.poll() is not None:
                raise KitError("gdb exited; see %s" % self.gdb_log)
            if marker in self._log_text():
                return
            time.sleep(0.2)
        raise KitError("gdb did not answer within %ds; see %s" % (limit, self.gdb_log))

    def request(self, msg):
        rid = (msg["hook"]["id"] if "hook" in msg else
               msg["command"]["id"] if "command" in msg else msg["unhook"])
        q = queue.Queue()
        self.pending[rid] = q
        try:
            with self.lock:
                self.sock.sendall((json.dumps(msg) + "\n").encode())
                try:
                    return q.get(timeout=REPLY_TIMEOUT_S)
                except queue.Empty:
                    pass
                # gdb is still resolving on its main thread, a lookup that can
                # run for minutes. Interrupt it: the module replies with the
                # interruption and nothing is armed.
                self.proc.send_signal(signal.SIGINT)
                try:
                    reply = q.get(timeout=INTERRUPT_GRACE_S)
                except queue.Empty:
                    raise KitError("no reply from gdb within %ds and it did not "
                                   "answer an interrupt; see %s"
                                   % (REPLY_TIMEOUT_S, self.gdb_log))
                reply.setdefault("error", "")
                reply["error"] = ("interrupted after %ds: %s"
                                  % (REPLY_TIMEOUT_S, reply["error"]))
                reply["ok"] = False
                return reply
        finally:
            self.pending.pop(rid, None)

    def _reader(self):
        buf = b""
        while True:
            try:
                chunk = self.sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    reply = json.loads(line)
                except ValueError:
                    continue
                q = self.pending.get(reply.get("reply"))
                if q is not None:
                    q.put(reply)
                else:
                    print("cpp-kit: late reply dropped: %s" % line.decode(errors="replace")[:300],
                          file=sys.stderr, flush=True)

    # -- lifecycle
    def start(self):
        for p in (self.record_log, self.gdb_log):
            Path(p).parent.mkdir(parents=True, exist_ok=True)
        self.log = open(self.gdb_log, "ab")
        env = dict(os.environ, CPPKIT_SOCK=self.sock_path,
                   CPPKIT_RECORD_LOG=self.record_log)
        argv = ["gdb", "-q", "-nx",
                "-iex", "set non-stop on",
                "-iex", "set pagination off",
                "-iex", "set confirm off",
                "-iex", "set width 0",
                "-iex", "set height 0",
                "-iex", "set breakpoint pending off"]
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=self.log,
                                     stderr=subprocess.STDOUT, env=env)
        self.send("set unwind-on-signal on")
        self.send("set unwind-on-timeout on")
        self.send("set direct-call-timeout %d" % DIRECT_CALL_TIMEOUT_S)
        self.send("handle %s nostop print pass" % " ".join(NOSTOP))
        # A SIGSTOP gdb sent to attach can surface as a signal once the
        # thread runs; passed on, it group-stops the process, which shows
        # only after detach, as a process stopped for good.
        self.send("handle SIGSTOP nostop print nopass")

        for i, pid in enumerate(self.pids):
            t = time.time()
            if i:
                self.send("add-inferior")
                self.send("inferior %d" % (i + 1))
            before = len(self._log_text())
            self.send("attach %d" % pid)
            self.send("echo CPPKIT-ATTACHED-%d\\n" % pid)
            self.wait_marker("CPPKIT-ATTACHED-%d" % pid, ATTACH_TIMEOUT_S)
            tail = self._log_text()[before:]
            for bad in ("ptrace: Operation not permitted", "No such process",
                        "Could not attach", "Cannot attach"):
                if bad in tail:
                    raise KitError("attach %d: %s; see %s" % (pid, bad, self.gdb_log))
            self.inferiors.append({"inferior": i + 1, "pid": pid,
                                   "attach_s": round(time.time() - t, 1)})

        self.send("source %s" % GDBKIT)
        end = time.time() + 60
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                raise KitError("gdb exited while sourcing gdbkit.py; see %s" % self.gdb_log)
            if time.time() > end:
                raise KitError("gdbkit.py opened no socket; see %s" % self.gdb_log)
            time.sleep(0.2)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        for _ in range(100):
            try:
                self.sock.connect(self.sock_path)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise KitError("could not connect to gdbkit.py's socket")
        threading.Thread(target=self._reader, name="cpp-kit-reader",
                         daemon=True).start()
        return self.settle()

    def settle(self):
        """The attach's own stop events re-park threads once; resume until
        no thread of any inferior is stopped under ptrace."""
        resends = 0
        for i in range(11):
            stopped = {p: _thread_states(p).get("t", 0) for p in self.pids}
            if not any(stopped.values()) or i == 10:
                break
            for inf in self.inferiors:
                self.send("inferior %d" % inf["inferior"])
                self.send("continue -a &")
            resends += 1
            time.sleep(1.0)
        return {"resumes": resends,
                "stopped_threads": {str(p): n for p, n in stopped.items() if n}}

    def close(self):
        try:
            if self.proc and self.proc.poll() is None:
                for inf in self.inferiors:
                    self.send("inferior %d" % inf["inferior"])
                    self.send("detach")
                self.send("quit")
                try:
                    self.proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
        except Exception:
            pass
        finally:
            for f in (self.sock, self.log):
                try:
                    f.close()
                except Exception:
                    pass
            try:
                os.unlink(self.sock_path)
                os.rmdir(self.sock_dir)
            except OSError:
                pass

    def handle(self):
        self.next_id += 1
        return "h%d" % self.next_id


_gdb = None
_hooks = {}   # handle -> the hook as the agent gave it


def _need_gdb():
    if _gdb is None:
        raise KitError("not attached; call attach first")
    if _gdb.proc.poll() is not None:
        raise KitError("gdb exited; its last words end %s. Its traps are still "
                       "in Firefox's code, every hook's and gdb's own in the "
                       "dynamic loader, and the next hit crashes that process; "
                       "threads gdb held stopped as it died stay stopped. Restart "
                       "Firefox through ffmcp before anything else, then attach "
                       "again with the new pids. attach accepts a call once gdb "
                       "is gone; the hooks went with it."
                       % _gdb.gdb_log)
    return _gdb


# A client may cut what it serves of a description: one cuts a tool's
# at 2048 chars. What is served is a brief with a pointer to docs; the
# docstring and, for hook, the parameter texts are the full text, which
# docs hands over whole.
_DOCS = {}   # tool name -> (function, [(parameter, its text)])


def _tool(brief, params=(), name=None):
    def register(fn):
        n = name or fn.__name__
        _DOCS[n] = (fn, list(params))
        server.tool(name=n, description=brief)(fn)
        return fn
    return register


@_tool("Attach one gdb to running Firefox processes and open the two logs. "
       "Read docs('attach') first: which pids and how to get them, what the "
       "Firefox build and its sandbox must be, what the logs hold, and the "
       "way back when gdb dies.")
def attach(pids: list[int], record_log: str, gdb_log: str) -> dict[str, Any]:
    """Attach one gdb to running Firefox processes and open the two logs.

    pids: the processes to hook, the parent's and each tab's, from a
    privileged script through ffmcp: Services.appinfo.processID and
    browsingContext.currentWindowGlobal.osPid. Firefox must run from a
    build with symbols and with security.sandbox.content.level at 0,
    both set through ffmcp's restart_firefox; the content sandbox refuses
    ptrace otherwise. Attaching the first process takes about 11 s on the
    CI build, gdb reading libxul's debug info once; each further process
    about 7 s.

    record_log: absolute path; every hook hit appends one JSON line here,
    and a process that dies one `exited` line; written by gdb itself, so
    it outlives this server.
    gdb_log: absolute path; gdb's own transcript: breakpoints that would
    not insert, refused reads, Python tracebacks, and one line per signal
    Firefox raised (SIGSEGV, SIGBUS, SIGSYS and SIGPIPE are normal
    operation: wasm guard pages, the sandbox, closed pipes). Most of its
    lines are stop notices, four per thread each time the kit stops
    Firefox for a command; a signal's line has `received signal`.

    Both paths are yours to read with your own tools; nothing here stops
    for you. One attach per server: this call starts gdb. Fresh bench,
    once you are done with the failed one: a process after a crash is
    `attach <pid>` through command; a further process gets its own
    inferior first, `add-inferior`, `inferior N`, `attach <pid>` in one
    call, one attach per call, and hooks with pids all are armed in it
    by gdb. To hold a new content process for the hooks before it runs
    anything, restart Firefox through ffmcp with `MOZ_DEBUG_CHILD_PAUSE=20`
    in its environment: every child then prints `debug me @ <pid>` on
    Firefox's stderr (get_firefox_output) and sleeps that many seconds
    in XRE_InitChildProcess, before any Gecko code of its own; attach it
    within that time. Should gdb itself
    die, every tool says so and this call is open again: restart Firefox
    first, its code still holding gdb's traps, the hooks' and gdb's own
    in the dynamic loader, and its threads stopped if gdb held them so
    as it died. A gdb that is stuck
    you end from the shell by the `gdb_pid` this reply gives: SIGTERM
    quits it cleanly, traps removed; SIGKILL after that leaves them, so
    restart Firefox; then attach again.
    Reply: gdb's pid, the inferiors with their pids and attach times,
    and how many threads were still stopped, which must be none.
    """
    global _gdb
    if _gdb is not None and _gdb.proc.poll() is None:
        held = [i["pid"] for i in _gdb.inferiors]
        raise KitError("gdb is up and holds %s; one attach per server. A process "
                       "is attached through command: `attach <pid>` on an "
                       "inferior without a process, else `add-inferior`, "
                       "`inferior N`, `attach <pid>` in one call; one attach per "
                       "call" % ("pids %s" % held if held else "no process"))
    if not pids:
        raise KitError("no pids")
    for p in (record_log, gdb_log):
        if not os.path.isabs(p):
            raise KitError("%r is not an absolute path" % p)
    if _gdb is not None:
        _gdb.close()   # a gdb that died: its socket and log handle
    g = Gdb(pids, record_log, gdb_log)
    try:
        state = g.start()
    except Exception:
        g.close()
        raise
    _gdb = g
    _hooks.clear()
    return {"gdb_pid": g.proc.pid, "inferiors": g.inferiors,
            "record_log": record_log, "gdb_log": gdb_log, **state}


AT_DOC = """Where the hook fires, under gdb's matching rules:
- a function name: bare (`GoToAnchor`, also arms namesakes in other
  scopes, overloads, template instantiations and the lambdas inside,
  which gdb names after the enclosing function) or `-qualified
  mozilla::PresShell::GoToAnchor` (no namesakes, still the overloads
  and lambdas). Appending narrows, a signature to one overload. A
  misspelling arms nothing.
- `PresShell.cpp:3195`: a line, in every copy of its function that has
  code on it, inlined or cloned, the rest of the copies listed unarmed;
  the way to name one function or lambda from a previous reply. A line
  with code in no copy arms nothing, the reply says where gdb would
  have slid. In optimized code the instruction you want can carry
  another line, an inlined header's: `disassemble /s` through command
  shows which, and its `*address` takes it.
- `*0x7f3a12345678`: an address from a reply's `locations`, that copy
  alone: the form for `return` at a function gdb also inlined. One
  process's address; re-hook after a re-attach.
- `name, exit`: the function's return, in the caller's frame, with
  `return_value`; `this->x` in log reads the object pinned at entry.
- `signal:SIGSEGV`: a signal, at the faulting instruction; takes `if`
  and `log` only. The thread stops for the hit and only while the hook
  is armed; the signal always passes on to Firefox. Not the way to a
  crash: MOZ_CRASH arrives as the same SIGSEGV as a wasm guard-page
  trap, and MOZ_ReportCrash is a header static, 626 copies in libxul.
  A crashed process waits in the crash handler: `bt` through command.
Cost: a name takes about 2 s, gdb expanding the units that hold the
matches, once per unit; a line in a .cpp file the same, one unit. Two
forms make gdb expand most of libxul, 160 s and 8 GB per process on
the CI build, kept for the session, every later hook then 4 to 6 s,
and the call is interrupted after 400 s with nothing armed: a line in
a header (every unit that includes it; hook header code by name, and
the reply lists each inlined instance with its enclosing function),
and a signature with a parameter type that every unit defines, the
strings (`nsAString`, `nsTSubstring<char16_t>`, measured), templates
and header-only classes generally. A signature of builtins and
pointers or references to classes with a vtable (`nsRange*`,
measured) costs as a name."""
AT_BRIEF = ("Where the hook fires: a function name, `PresShell.cpp:3195`, "
            "`*0x7f3a12345678`, `name, exit` or `signal:SIGSEGV`. The forms "
            "and what each costs gdb are in docs('hook'): read them before "
            "your first hook.")
IF_DOC = ("C++ condition, evaluated in the frame that hit; the hook acts and "
          "records only where it is nonzero. An error evaluating it is an "
          "error record. gdb's convenience variables are yours in it, one "
          "store for the whole gdb that outlives hits, threads and processes: "
          "`set $n = 0` through command, then `$n++ < 1` here acts once. "
          "`$name = expr` in any action stores the value's bytes, not gdb's "
          "reference to the frame it came from: gdb aborted twice on "
          "`$splitbreak = aRange.end` in a log once the first hit's frame "
          "was gone.")
SET_DOC = ("An assignment, `this->mX = -1`, run before `log`, so a log of the "
           "same member shows what it took. It writes the one place the debug "
           "info names for the variable at that address; the optimized build "
           "may hold the value elsewhere too, a register loaded earlier, a "
           "folded constant, which the write does not reach, while reading "
           "the variable back shows only the place written. Sure: a parameter "
           "at the function's first instruction (`*address` of the entry, "
           "not the by-name hook, which stops after the prologue) and "
           "`return`. Forced by the compiler's aliasing rules: memory that "
           "another function reads, or that this function reads again after "
           "an opaque call. Not reliable: a local mid-function; its proof is "
           "a hook downstream of the use, never the read-back. It alters the "
           "inferior, which gdb's manual bars from the stop method, so the hit "
           "parks the "
           "thread and writes from gdb's main loop, like `return`; `held_ms` "
           "in the record says how long: about 4 ms, plus about 90 ms at "
           "every hit for each field name after a `.` or `->` on anything "
           "but `this` (`aRange.start`, `mCharacterGlyphs[0].mValue`: gdb's "
           "parser looks such a name up as a C++ symbol through every "
           "enclosing namespace and using-directive, anew at every hit and "
           "once per occurrence, through a convenience variable too, "
           "`$p->mValue`), so keep expressions to locals, "
           "parameters and members of `this`; a hook's first hit adds "
           "seconds while gdb expands the debug info. While the thread is "
           "held, every ffmcp call to that tab returns `BiDi command "
           "timeout` although the navigation or script completed: read the "
           "page again afterwards instead of retrying.")
LOG_DOC = ("Expressions read after `set`, each recorded as gdb prints it, "
           "under `values`.")
PIDS_DOC = ("Which attached processes to arm, by pid from attach's reply or "
            "`info inferiors`: a list, or the word all for every attached "
            "process, those attached later through command included. A hook "
            "armed in the parent fires on the browser's own work too, chrome "
            "layout for a layout hook, and holds the parent's main thread, "
            "which stalls every ffmcp call, not only the tab's: name the "
            "tab's process unless the bug is in the parent. A pid that is "
            "not attached is an error; rows outside the list read `not in "
            "pids`. A tab does not keep its process: a navigation to another "
            "site moves it to a new one, and so does the end of its process, "
            "and there no hook is armed while the page calls keep answering. "
            "After a navigation, and when a hook that should fire stays "
            "silent, read the tab's `osPid` again and compare it with the "
            "rows' pids; a new process is attached through command, "
            "docs('attach').")
RETURN_DOC = ("Pop the frame with this value, skipping the body: `-7`, `false`, "
              "`nullptr`; `\"\"` for a void function. gdb refuses it at an "
              "inlined copy (`Can not force return from an inlined function`), "
              "an error record; hook the out-of-line copy by its `*address` "
              "from the reply.")
EXIT_DOC = ("Also trap the function's return: a second record in the caller's "
            "frame with `return_value`, where `this->x` in log reads the "
            "object pinned at entry. Same as `, exit` in `at`.")


def _rows(g, reply):
    """The reply's locations as one row per inferior, with its pid: the
    reply carries gdb's current inferiors and, for a dead one, the pid
    it had; the server's list follows it."""
    if isinstance(reply.get("inferiors"), list):
        g.inferiors = reply["inferiors"]
        g.pids = [i["pid"] for i in g.inferiors]
    pid_of = reply.get("pid_of") or {str(i["inferior"]): i["pid"] for i in g.inferiors}
    rows = []
    for l in reply.get("locations") or []:
        infs = l.get("inferiors") if isinstance(l.get("inferiors"), list) else []
        for n in infs or [None]:
            rows.append({"loc": l.get("loc"), "inferior": n, "pid": pid_of.get(str(n)),
                         "copy": l.get("copy"), "function": l.get("function"),
                         "file": l.get("file"), "line": l.get("line"),
                         "address": l.get("address"), "status": l.get("status")})
    return rows


def _hook(at: Annotated[str, Field(description=AT_BRIEF)],
          pids: Annotated[list[int] | Literal["all"], Field(description=PIDS_DOC)],
          if_: Annotated[str | None, Field(alias="if", description=IF_DOC)] = None,
          set: Annotated[str | None, Field(description=SET_DOC)] = None,
          log: Annotated[list[str] | None, Field(description=LOG_DOC)] = None,
          return_: Annotated[str | None, Field(alias="return", description=RETURN_DOC)] = None,
          exit: Annotated[bool, Field(description=EXIT_DOC)] = False) -> dict[str, Any]:
    """Arm a hook: an action list at a place in Firefox's C++.

    A hook fires, acts, resumes the thread and appends a record to the
    record log; it never stops for you. Read the record log for hits and
    gdb's transcript for what gdb refused.

    `at` says where, under gdb's matching rules; what gdb resolves is
    what is armed, and the reply lists it. Its forms and what each costs
    gdb are under `at` below: read them before your first hook. The
    actions are C++ expressions for gdb's evaluator, evaluated on the
    hooked thread in the frame that hit: `if` selects the occurrence,
    `set` assigns (`this->mX = -1`), `log` reads, `return` pops the frame
    with that value and skips the body, `exit` also traps the return.
    `if` and `log` run inside gdb's stop method; `set`, `return` and
    `exit` alter the inferior, which gdb's manual bars there, so a hook
    with one parks the thread and acts from gdb's main loop. A
    call in an expression runs Firefox code on that thread; gdb refuses
    one to a method it finds inlined (`Cannot evaluate function -- may
    be inlined`), so read the member, not its getter. A null `this` or a
    call that faults is an error record, not a stop. The CI debug build
    is optimized: a local can be `<optimized out>`, and an `if` or `log`
    on one is an error record; hook the line that uses the value, or
    read the field it came from. gdb parses `if` at every location when
    the hook is armed: where a name is absent, an inlined copy without
    the parameter, that location is not armed and its row says so,
    `condition invalid: No symbol "aRange" in current context`; where
    it parses nowhere, nothing is armed.

    Reply: `handle` for unhook, `resolve_s`, the seconds gdb took to
    resolve `at`, and `locations`, one row per location gdb resolved:
    `loc`, the row's id for unhook, kept for the hook's life, while gdb's
    own location numbers shift on every attach; `copy`, which copy of the function
    it is, the out-of-line one or `inlined into <caller> at <file:line>`;
    function, file, line, address, inferior and pid; `status`: `armed`,
    `not in pids`, `condition invalid: ...`, `unhooked`, `gone` for a
    process that died, its pid kept, or for a line hook `not armed: no
    code on line N in this copy`.
    `resolved_per_inferior` counts the armed rows; `copies`, for a line
    in a function gdb also inlined, how many of its copies carry the
    line. A line with code in no copy arms nothing: the reply names the
    line gdb would slide to, its function and source, and how to accept
    it, by that line or its `*address`. A record carries `loc` and
    `copy` of the row that fired. A hook that acts (`set`, `return`,
    `exit`) acts at every armed row; `return` at a lambda or a namesake
    pops that frame with your value, so read the table and narrow `at`
    or unhook a row if it is not what you meant. A record with an
    `error` field is a hook that fired and failed: which action, the
    exception, the location. Hooks outlive the process: after `kill` and
    `attach` through command, gdb re-sets them in the new one. A process
    that dies writes an `exited` record with its inferior and pid, and
    its rows read `gone` from then on; gdb learns of the death at once
    while the process runs, and only at the next command that touches it
    if a hook was holding its thread for an action at that moment.
    """
    g = _need_gdb()
    hid = g.handle()
    spec = {"id": hid, "at": at, "pids": pids, "if": if_, "set": set, "log": log,
            "return": return_, "exit": exit}
    t = time.time()
    reply = g.request({"hook": spec})
    resolve_s = round(time.time() - t, 1)
    out = {"handle": hid, "armed": bool(reply.get("ok")), "resolve_s": resolve_s,
           "locations": _rows(g, reply)}
    if reply.get("signal"):
        out["signal"] = reply["signal"]
    if reply.get("resolved"):
        out["resolved_per_inferior"] = reply["resolved"]
    if reply.get("copies"):
        out["copies"] = reply["copies"]
    if reply.get("error"):
        out["error"] = reply["error"]
    if out["armed"]:
        _hooks[hid] = spec
    return out


@functools.wraps(_hook)
def hook(**kw):
    kw = {{"if": "if_", "return": "return_"}.get(k, k): v for k, v in kw.items()}
    return _hook(**kw)


_tool("Arm a hook: an action list at a place in Firefox's C++. It fires, "
      "acts, resumes the thread and appends a record to the record log; it "
      "never stops for you. Read docs('hook') before your first hook: the "
      "forms of `at` and what each costs gdb, the actions, the reply.",
      [("at", AT_DOC), ("pids", PIDS_DOC), ("if", IF_DOC), ("set", SET_DOC),
       ("log", LOG_DOC), ("return", RETURN_DOC), ("exit", EXIT_DOC)],
      name="hook")(hook)


@_tool("Remove a hook by the handle its reply gave, or one row of it by the "
       "row's `loc`. docs('unhook') is the full text.")
def unhook(handle: str) -> dict[str, Any]:
    """Remove a hook by the handle its reply gave, or one row of it.

    The handle removes the hook in every inferior. A row's `loc` from the
    reply, `h3.2`, stops that one copy or process; the hook stays and the
    reply carries its table with the row `unhooked`. For a signal hook,
    the last one on that signal puts the signal back to not stopping.
    """
    g = _need_gdb()
    reply = g.request({"unhook": handle})
    if "." not in handle:
        _hooks.pop(handle, None)
    out = {"handle": handle, "removed": bool(reply.get("ok"))}
    if reply.get("locations"):
        out["locations"] = _rows(g, reply)
    if reply.get("error"):
        out["error"] = reply["error"]
    return out


# Execution is the kit's: these, with or without `&`, are refused.
_EXEC = re.compile(r"^\s*(c|cont|continue|n|next|s|step|si|stepi|ni|nexti|"
                   r"fin|finish|u|until|adv|advance|r|run|start|starti|jump|"
                   r"signal|interrupt|q|quit|exit)(\s|$)", re.M)


@_tool("Run gdb commands in the attached Firefox and return gdb's output: "
       "gdb's CLI beside hook, for everything the hooks do not catch. Read "
       "docs('command') first: what stops Firefox and for how long, what is "
       "refused, and the way back from a crash.")
def command(command: Annotated[str, Field(
        description="gdb commands, one per line, as at gdb's prompt.")]) -> dict[str, Any]:
    """Run gdb commands in the attached Firefox and return gdb's output.

    The escape hatch beside hook, in the debugger's own language, gdb's
    CLI: the hooks catch values in flight; this is for everything else.
    `info threads`; `thread 1.7` then `bt 12`, `frame 2`, `info locals`,
    `p this->mX`; `ptype`, `info line PresShell.cpp:3307`, `info symbol`,
    `list`; `info breakpoints` (the hooks are gdb breakpoints: remove
    them with unhook, never `delete`); `kill`; `add-inferior`, `inferior
    N`, `attach <pid>` for a further process, one attach per call (a bare
    `attach` on an inferior that has a process would kill it: refused,
    docs('attach')). A command
    that resolves a name (`info functions Regex`, `list Foo::Bar`) costs
    what the hook parameter `at` says, and is interrupted after 400 s.

    Firefox runs while you look. gdb refuses a command that needs a
    frame while the thread runs; then the kit stops every thread, runs
    the command and resumes: `stopped_ms` in the reply is how long
    Firefox stood still, timers, IPC and the page with it, so keep such
    calls few and short and select the thread in the same call. When
    the tool returns every thread runs again, except after `kill` and
    `detach`. Execution commands (continue, next, step, finish, until,
    interrupt, quit and their aliases) are refused: resumption is the
    kit's; a value at a function's return is a hook with `exit`.

    A crashed process waits in the crash handler, its stack intact:
    gdb_log names the thread, `bt` on it here. Then `kill`, or nothing
    if gdb reports no process; reload so Firefox spawns a new content
    process; take its pid through ffmcp;
    `attach <pid>` here. The kit resumes it, and `inferiors` in the
    reply lists the pids gdb now holds. The hooks survive: gdb re-sets
    them in the new process, so unhook the one that crashed it before
    attaching, and re-hook any `*address` one. What `set` changed died
    with the old process.

    Reply: `output`, gdb's text, cut at 30000 chars; `error`, gdb's
    refusal, the output before it lost; `stopped_ms`, with
    `still_running` when threads did not stop within 10 s and the
    command ran anyway; `resumed`, threads the kit set running;
    `inferiors`.
    """
    g = _need_gdb()
    text = command.strip()
    if not text:
        raise KitError("empty command")
    m = _EXEC.search(text)
    if m:
        raise KitError("%s: execution is the kit's. A thread stops only for the "
                       "length of a command that needs it stopped and runs again "
                       "when the tool returns; a value at a function's return is "
                       "a hook with exit." % m.group(1))
    g.next_cmd += 1
    reply = g.request({"command": {"id": "c%d" % g.next_cmd, "text": text}})
    if isinstance(reply.get("inferiors"), list):
        g.inferiors = reply["inferiors"]
        g.pids = [i["pid"] for i in g.inferiors]
    out = {"ok": bool(reply.get("ok")), "output": reply.get("output", "")}
    for k in ("error", "stopped_ms", "still_running", "resumed", "resume_error"):
        if reply.get(k) is not None:
            out[k] = reply[k]
    out["inferiors"] = reply.get("inferiors")
    if out["ok"] and re.search(r"^\s*attach\b", text, re.M):
        out.update(g.settle())
    return out


@server.tool()
def docs(tool: Literal["attach", "hook", "unhook", "command"] | None = None) -> str:
    """The full text on a tool, its description and its parameters',
    longer than a client may pass on: `tool` is attach, hook, unhook or
    command; without one, all four. Read it before the first call.
    """
    out = []
    for name in [tool] if tool else list(_DOCS):
        fn, params = _DOCS[name]
        out.append("\n\n".join(["# %s\n\n%s" % (name, inspect.getdoc(fn))]
                               + ["%s: %s" % p for p in params]))
    return "\n\n".join(out)


def main():
    try:
        server.run(transport="stdio")
    finally:
        if _gdb is not None:
            _gdb.close()


if __name__ == "__main__":
    main()
