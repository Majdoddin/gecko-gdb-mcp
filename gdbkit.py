# Copyright (c) 2026 Ruhollah Majdoddin
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
# gecko-gdb-mcp: the file gdb sources at attach.
#
# Speaks a JSON line protocol over a Unix socket with server.py, three
# messages, hook, unhook and command, and writes one record per hit to
# the record log. A hook is a gdb.Breakpoint whose stop method evaluates
# `if` and `log` and returns False; `set`, `return` and `exit` alter the
# inferior, which gdb's manual bars from the stop method, so a hook with
# one parks the thread and runs them from gdb's main loop; a signal hook
# is a handler on gdb's stop
# event that resumes the thread itself; a command runs on gdb's main
# thread and stops every thread for its own length only when gdb refuses
# it on a running one. Nothing here stops for the agent.
#
# Environment, set by the server before it spawns gdb:
#   CPPKIT_SOCK        path of the socket this file listens on
#   CPPKIT_RECORD_LOG  path of the record log, appended, one JSON per line
import gdb
import json
import os
import re
import socket
import threading
import time

_SOCK = os.environ["CPPKIT_SOCK"]
_RECORD = open(os.environ["CPPKIT_RECORD_LOG"], "a", buffering=1)

_hooks = {}            # handle -> Hook
_gone = {}             # inferior num -> pid of the process that died there
_signal_hooks = {}     # "SIGSEGV" -> {handle: SignalHook}
_conn = None
_wlock = threading.Lock()
_rlock = threading.Lock()

SIGNAL_ACTIONS = ("if", "log")   # set, return, exit at a faulting instruction: open


# ---------------------------------------------------------------- records

def _record(obj):
    obj.setdefault("t", time.time())
    with _rlock:
        _RECORD.write(json.dumps(obj) + "\n")


def _send(obj):
    c = _conn
    if c is None:
        return
    data = (json.dumps(obj) + "\n").encode()
    with _wlock:
        try:
            c.sendall(data)
        except OSError:
            pass


def _ids():
    """inferior num, pid and per-inferior thread num of the selected thread."""
    d = {"inferior": None, "pid": None, "thread": None}
    try:
        i = gdb.selected_inferior()
        d["inferior"], d["pid"] = i.num, i.pid
    except Exception:
        pass
    try:
        d["thread"] = gdb.selected_thread().num
    except Exception:
        pass
    return d


def _where():
    """Function, file, line and pc of the frame that stopped."""
    try:
        f = gdb.selected_frame()
    except Exception as e:
        return {"error": "selected_frame: %s" % e}
    d = {}
    try:
        d["function"] = f.name()
    except Exception as e:
        d["function"] = "error: %s" % e
    try:
        sal = f.find_sal()
        if sal is not None:
            d["line"] = sal.line
            d["file"] = sal.symtab.filename if sal.symtab is not None else None
    except Exception as e:
        d["file"] = "error: %s" % e
    try:
        d["pc"] = hex(int(f.pc()))
    except Exception as e:
        d["pc"] = "error: %s" % e
    return d


def _backtrace(limit=25):
    try:
        return gdb.execute("bt %d" % limit, to_string=True).splitlines()
    except Exception as e:
        return ["error: %s" % e]


def _error(hook, action, exc, **extra):
    rec = {"hook": hook.hid, "at": hook.at, "error": {
        "action": action, "exception": "%s: %s" % (type(exc).__name__, exc),
        "location": _where()}}
    rec.update(_ids())
    rec.update(extra)
    _record(rec)


def _loc_info(loc):
    d = {"address": None, "function": None, "file": None, "line": None,
         "inferiors": None}
    try:
        d["address"] = hex(int(loc.address))
    except Exception as e:
        d["address"] = "error: %s" % e
    try:
        d["function"] = loc.function
    except Exception as e:
        d["function"] = "error: %s" % e
    try:
        d["inferiors"] = list(loc.thread_groups)
    except Exception as e:
        d["inferiors"] = "error: %s" % e
    try:
        src = loc.source
        if src:
            d["file"], d["line"] = src[0], src[1]
    except Exception as e:
        d["file"] = "error: %s" % e
    return d


_LINE_SPEC = re.compile(r"^([^*\s].*):(\d+)$")


def _strip_params(name):
    """'Obj::step(int) const' -> 'Obj::step'; templates keep their brackets."""
    s = (name or "").strip()
    for q in (" const", " volatile"):
        while s.endswith(q):
            s = s[:-len(q)]
    if not s.endswith(")"):
        return s
    depth = 0
    for i in range(len(s) - 1, -1, -1):
        if s[i] == ")":
            depth += 1
        elif s[i] == "(":
            depth -= 1
            if depth == 0:
                return s[:i]
    return s


def _fn_block(pc, pspace):
    """The innermost block with a function at pc: the copy that owns it."""
    b = pspace.block_for_pc(int(pc))
    while b is not None and b.function is None:
        b = b.superblock
    return b


def _pspace_of(loc):
    """The program space a location lives in: its inferior's."""
    try:
        nums = set(loc.thread_groups)
        for inf in gdb.inferiors():
            if inf.num in nums:
                return inf.progspace
    except Exception:
        pass
    return gdb.current_progspace()


def _copy_of(pc, pspace=None, owner=None):
    """Which copy of which function owns pc: the out-of-line one, or an
    inlined one with its call site, which gdb keeps as the inlined
    symbol's file and line. `function` is the full name, the same for
    every copy; `range` tells the copies apart. `owner`, the function
    gdb names for the location, picks that function's block when the
    innermost one is a callee inlined at its first instruction."""
    d = {"function": None, "copy": None, "range": None, "inlined": False}
    if pc is None:
        return d
    try:
        b = _fn_block(pc, pspace or gdb.current_progspace())
        if b is None:
            return d
        if owner:
            up = b
            while up is not None and not (up.is_static or up.is_global):
                f = up.function
                if f is not None:
                    n = _strip_params(f.name)
                    if owner in (n, f.linkage_name) or n.endswith("::" + owner):
                        b = up
                        break
                up = up.superblock
        d["function"] = b.function.name
        d["range"] = (int(b.start), int(b.end))
        outer = b.superblock
        while (outer is not None and outer.function is None
               and not (outer.is_static or outer.is_global)):
            outer = outer.superblock
        if outer is not None and outer.function is not None:
            d["inlined"] = True
            site = ""
            try:
                st = b.function.symtab
                if st is not None:
                    site = " at %s:%d" % (os.path.basename(st.filename),
                                          b.function.line)
            except Exception:
                pass
            d["copy"] = "inlined into %s%s" % (_strip_params(outer.function.name),
                                               site)
        else:
            d["copy"] = _strip_params(b.function.name)
    except Exception as e:
        d["copy"] = "error: %s" % e
    return d


def _source_line(filename, line):
    try:
        out = gdb.execute("list %s:%d,%d" % (filename, line, line), to_string=True)
        for l in (out or "").splitlines():
            m = re.match(r"^\s*(\d+)\s(.*)$", l)
            if m and int(m.group(1)) == line:
                return m.group(2).strip()
    except Exception:
        pass
    return None


def _dry_run(location, want):
    """gdb's linespec for a line, no breakpoint: (every sal, the exact
    ones, gdb's refusal)."""
    try:
        sals = list(gdb.decode_line(location)[1] or [])
    except Exception as e:
        return [], [], "%s" % e
    return sals, [s for s in sals if s.line == want], None


# ---------------------------------------------------------------- actions

_ASSIGN = re.compile(r"^\s*\$([A-Za-z_]\w*)\s*=(?!=)\s*(.+?)\s*$", re.S)


def _snapshot(v):
    """The value's bytes under its type, with no location. A convenience
    variable assigned by gdb's evaluator from a local the optimizer keeps in
    register pieces stores a reference to that frame, and the next
    assignment writes through it into a frame that may be gone: gdb
    aborts (sourceware bugs 34614 and 34615)."""
    try:
        return gdb.Value(v.bytes, v.type)
    except Exception:
        return int(v)


def _eval(expr):
    """gdb's evaluator, except that `$name = rhs` stores a snapshot."""
    m = _ASSIGN.match(expr)
    if not m:
        return gdb.parse_and_eval(expr)
    v = _snapshot(gdb.parse_and_eval(m.group(2)))
    gdb.set_convenience_variable(m.group(1), v)
    return v


def _eval_if(hook, msg):
    """True when the hook's `if` selects this occurrence. Errors are records."""
    if not hook.if_expr:
        return True
    try:
        return bool(int(_eval(hook.if_expr)))
    except Exception as e:
        _error(hook, "if", e)
        return False


def _eval_log(hook, msg, rewrite=None):
    vals = {}
    for expr in hook.log_exprs:
        e2 = rewrite(expr) if rewrite else expr
        try:
            vals[expr] = str(_eval(e2))
        except Exception as e:
            vals[expr] = "error: %s" % e
    msg["values"] = vals


def _eval_set(hook, msg):
    if not hook.set_expr:
        return
    try:
        _eval(hook.set_expr)
        msg["set"] = hook.set_expr
    except Exception as e:
        msg["set"] = "error: %s" % e
        _error(hook, "set", e)


def _resume(inf, num, hook, action, extra):
    """Select the thread inferior-qualified and let it run; records errors."""
    errs = []
    try:
        gdb.execute("thread %d.%d" % (inf, num), to_string=True)
    except Exception as e:
        errs.append("thread: %s" % e)
    try:
        gdb.execute("continue &", to_string=True)
    except Exception as e:
        errs.append("continue: %s" % e)
    if errs:
        _record({"hook": hook.hid, "at": hook.at, "inferior": inf, "thread": num,
                 "error": {"action": action, "exception": "; ".join(errs)},
                 **extra})


def _do_act(hook, inf, num, ids, t_stop, msg):
    """On gdb's main loop after stop() parked the thread: `set`, then `log`,
    then `return`, the exit trap, or plain resume. gdb's manual bars the
    stop method from altering the inferior, so every write waits here."""
    try:
        gdb.execute("thread %d.%d" % (inf, num), to_string=True)
    except Exception as e:
        msg["error"] = {"action": "thread", "exception": str(e)}
    _eval_set(hook, msg)
    _eval_log(hook, msg)
    if hook.ret_expr is not None:
        try:
            rtype = str(gdb.selected_frame().function().type.target())
        except Exception:
            rtype = None
        _record(msg)
        _do_return(hook, inf, num, ids, t_stop, rtype)
        return
    if hook.exit_on:
        try:
            this_val = _snapshot(gdb.parse_and_eval("this"))
        except Exception:
            this_val = None
        _record(msg)
        _do_exit(hook, inf, num, ids, t_stop, this_val)
        return
    msg["held_ms"] = round((time.monotonic() - t_stop) * 1000.0, 2)
    _record(msg)
    _resume(inf, num, hook, "set", {})


def _do_return(hook, inf, num, ids, t_stop, rtype):
    """On gdb's main loop after stop() parked the thread: pop the frame."""
    rec = {"hook": hook.hid, "at": hook.at, "returned": hook.ret_expr,
           "type": rtype, **ids}
    try:
        try:
            gdb.execute("thread %d.%d" % (inf, num), to_string=True)
            try:
                gdb.execute("return " + hook.ret_expr, to_string=True)
            except gdb.error as e:
                if rtype is None:
                    raise
                try:
                    gdb.execute("return (%s)(%s)" % (rtype, hook.ret_expr),
                                to_string=True)
                except Exception as e2:
                    raise RuntimeError("%s; cast retry: %s" % (e, e2))
        except Exception as e:
            rec["error"] = {"action": "return",
                            "exception": "%s: %s" % (type(e).__name__, e)}
    finally:
        try:
            gdb.execute("continue &", to_string=True)
        except Exception as e:
            rec["error"] = {"action": "return", "exception": "continue: %s" % e}
        rec["held_ms"] = round((time.monotonic() - t_stop) * 1000.0, 2)
        _record(rec)


class ExitBP(gdb.FinishBreakpoint):
    """The second trap, at the return address of the frame that hit."""

    def __init__(self, frame, hook, this_val):
        super().__init__(frame, internal=True)
        self.hook = hook
        self.this_val = this_val

    def stop(self):
        hook = self.hook
        msg = {"hook": hook.hid, "at": hook.at, "exit": True, **_ids(),
               "where": _where()}
        try:
            if self.this_val is not None:
                try:
                    gdb.set_convenience_variable("this", self.this_val)
                except Exception as e:
                    msg["this"] = "error: %s" % e
            _eval_log(hook, msg, rewrite=lambda s: s.replace("this->", "$this->"))
            try:
                rv = self.return_value
                msg["return_value"] = str(rv) if rv is not None else None
            except Exception as e:
                msg["return_value"] = "error: %s" % e
        except Exception as e:
            _error(hook, "exit", e)
        _record(msg)
        return False

    def out_of_scope(self):
        _record({"hook": self.hook.hid, "at": self.hook.at,
                 "exit": "out of scope", **_ids()})


def _do_exit(hook, inf, num, ids, t_stop, this_val):
    """On gdb's main loop after stop() parked the thread: arm the exit trap."""
    rec = {"hook": hook.hid, "at": hook.at, "armed_exit": True, **ids}
    try:
        gdb.execute("thread %d.%d" % (inf, num), to_string=True)
        ExitBP(gdb.newest_frame(), hook, this_val)
    except Exception as e:
        rec["error"] = {"action": "exit",
                        "exception": "%s: %s" % (type(e).__name__, e)}
    finally:
        try:
            gdb.execute("continue &", to_string=True)
        except Exception as e:
            rec["error"] = {"action": "exit", "exception": "continue: %s" % e}
        rec["held_ms"] = round((time.monotonic() - t_stop) * 1000.0, 2)
        _record(rec)


# ---------------------------------------------------------------- hooks

def _parse_at(at):
    """'-qualified name, exit' -> ('name', exit=True, qualified=True).

    The rest of the string is gdb's to parse: a name, a signature, a
    file:line. `-qualified` is a keyword of gdb's Python API, not part of
    the location string, so it is split off here.
    """
    s = at.strip()
    exit_on = False
    if "," in s:
        head, tail = s.rsplit(",", 1)
        if tail.strip() == "exit":
            s, exit_on = head.strip(), True
    qualified = False
    if s.startswith("-qualified"):
        s, qualified = s[len("-qualified"):].strip(), True
    return s, exit_on, qualified


class Hook(gdb.Breakpoint):
    """Created disabled and without its stop method, which is set on the
    instance once the locations are checked: gdb allows a condition, set
    for its parse verdict per location, only on a breakpoint whose Python
    object has no `stop`. A hit meanwhile waits in the kernel until this
    code returns, armed.

    Rows are the kit's: gdb numbers locations by their place in a list it
    keeps sorted by address and re-sorts on every re-set, an attach
    included, so a row is keyed by inferior and address and numbered
    once, the first time the kit sees it."""

    def __init__(self, hid, at, spec, location, exit_on, qualified):
        self.armed = False
        self.hid = hid
        self.at = at
        self.loc_spec = location
        self.if_expr = spec.get("if")
        self.set_expr = spec.get("set")
        self.log_exprs = list(spec.get("log") or [])
        self.ret_expr = spec.get("return")
        self.exit_on = exit_on or bool(spec.get("exit"))
        self.pids = spec.get("pids") or "all"
        self.status = {}     # row key -> why it is not armed
        self.rows = {}       # row key -> row number, never reused
        self.map = {}        # (inferior, pc) -> (row id, copy), None after a miss
        # A hook by name: the copy is that function's, not a callee's
        # inlined at its first instruction. A line or an address: the
        # innermost copy, the inlining is the point.
        self.owner = (None if _LINE_SPEC.match(location) or location.startswith("*")
                      else _strip_params(location))
        if qualified:
            super().__init__(function=location, qualified=True)
        else:
            super().__init__(location, gdb.BP_BREAKPOINT)

    def row_id(self, key):
        """The row number of a location key, given once."""
        n = self.rows.get(key)
        if n is None:
            n = self.rows[key] = len(self.rows) + 1
        return "%s.%d" % (self.hid, n)

    def row_of(self, inf, pc):
        """The table row that owns pc in that inferior; rebuilt once after
        a re-set."""
        k = (inf, pc)
        if k not in self.map:
            self.map = {}
            for r in _table(self):
                for n in r["_key"][0]:
                    self.map[(n, r["address"])] = (r["loc"], r["copy"])
            self.map.setdefault(k, None)
        return self.map.get(k)

    def _stop(self):
        if not self.armed:
            return False
        try:
            ids = _ids()
            where = _where()
            msg = {"hook": self.hid, "at": self.at, **ids, "where": where}
            row = self.row_of(ids.get("inferior"), where.get("pc"))
            if row:
                msg["loc"], msg["copy"] = row
            if not _eval_if(self, msg):
                return False
            if self.set_expr or self.ret_expr is not None or self.exit_on:
                t_stop = time.monotonic()
                inf, num = ids["inferior"], ids["thread"]
                gdb.post_event(
                    lambda: _do_act(self, inf, num, ids, t_stop, msg))
                return True
            _eval_log(self, msg)
            _record(msg)
        except Exception as e:
            try:
                _error(self, "stop", e)
            except Exception:
                pass
        return False


class SignalHook:
    """A hook on `signal:NAME`: fires from gdb's stop event, resumes itself."""

    def __init__(self, hid, at, name, spec):
        self.hid = hid
        self.at = at
        self.name = name
        self.if_expr = spec.get("if")
        self.log_exprs = list(spec.get("log") or [])
        self.pids = spec.get("pids") or "all"

    def fire(self, event):
        ids = _ids()
        if self.pids != "all" and ids.get("pid") not in self.pids:
            return
        msg = {"hook": self.hid, "at": self.at, "signal": self.name, **ids,
               "where": _where()}
        try:
            if not _eval_if(self, msg):
                return
            _eval_log(self, msg)
            msg["backtrace"] = _backtrace()
            _record(msg)
        except Exception as e:
            _error(self, "stop", e)


def _on_stop(event):
    if not isinstance(event, gdb.SignalEvent):
        return
    name = event.stop_signal
    hooks = _signal_hooks.get(name)
    if not hooks:
        return
    thread = getattr(event, "inferior_thread", None)
    if thread is None:
        try:
            thread = gdb.selected_thread()
        except Exception:
            thread = None
    if thread is not None:
        try:
            thread.switch()
        except Exception:
            pass
    for h in list(hooks.values()):
        h.fire(event)
    if thread is not None and _cmd is None:   # a waiting command resumes it
        inf, num = thread.inferior.num, thread.num
        first = next(iter(hooks.values()))
        gdb.post_event(lambda: _resume(inf, num, first, "signal-resume",
                                       {"signal": name}))


def _on_exit(event):
    """A process is gone: gdb keeps its inferior, empty, and its hooks'
    locations there. Remember the pid for the rows and record the exit."""
    inf = getattr(event, "inferior", None)
    if inf is None:
        return
    pid = _gone[inf.num] = inf.pid or _gone.get(inf.num)
    rec = {"event": "exited", "inferior": inf.num, "pid": pid}
    code = getattr(event, "exit_code", None)
    if code is not None:
        rec["exit_code"] = code
    _record(rec)


def _now():
    """The live inferiors and, for every inferior gdb has, its pid or the
    pid it had: reply fields the server maps rows onto."""
    return {"inferiors": _inferiors(),
            "pid_of": {str(inf.num): inf.pid or _gone.get(inf.num)
                       for inf in gdb.inferiors()}}


def _handle(name, stop):
    gdb.execute("handle %s %s print pass" % (name, "stop" if stop else "nostop"),
                to_string=True)


def _count_per_inferior(locs):
    """Locations per inferior that has a process, from a breakpoint's list."""
    counts = {inf.num: 0 for inf in gdb.inferiors() if inf.pid}
    for l in locs:
        for n in l.get("inferiors") or []:
            counts[n] = counts.get(n, 0) + 1
    return counts


def _key_of(l):
    """A location's row key: its inferiors and its address, as the row
    prints them."""
    try:
        nums = tuple(sorted(l.thread_groups))
    except Exception:
        nums = ()
    try:
        addr = hex(int(l.address))
    except Exception as e:
        addr = "error: %s" % e
    return (nums, addr)


def _table(h):
    """One row per location, in row order: the row id for unhook, the
    copy, the status. Keys starting with `_` are for the copies count and
    the record map, dropped by _clean."""
    rows = []
    try:
        locs = list(h.locations)
    except Exception as e:
        return [{"function": "error: locations: %s" % e, "status": "error"}]
    live = {inf.num for inf in gdb.inferiors() if inf.pid}
    for l in locs:
        d = _loc_info(l)
        key = _key_of(l)
        d["_key"] = key
        d["loc"] = h.row_id(key)
        gone = bool(key[0]) and not (set(key[0]) & live)
        try:
            c = _copy_of(l.address, _pspace_of(l), h.owner)
        except Exception as e:
            c = {"copy": "error: %s" % e}
        d["copy"] = c.get("copy")
        if d.get("function") is None and c.get("function"):
            d["function"] = _strip_params(c["function"])
        d["_fn"], d["_range"], d["_inlined"] = (c.get("function"), c.get("range"),
                                                c.get("inlined"))
        d["status"] = "gone" if gone else h.status.get(key, "armed")
        rows.append(d)
    rows.sort(key=lambda r: h.rows[r["_key"]])
    return rows


def _clean(rows):
    return [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]


def _apply_pids(h):
    """Disable the locations in inferiors outside the hook's pids; run
    again when an inferior is added, since gdb re-sets the hook there."""
    if h.pids == "all":
        return
    live = {inf.num for inf in gdb.inferiors() if inf.pid}
    want = {inf.num for inf in gdb.inferiors() if inf.pid in h.pids}
    for l in h.locations:
        key = _key_of(l)
        if h.status.get(key):
            continue
        groups = set(key[0])
        if groups and (groups & live) and not (groups & want):
            l.enabled = False
            h.status[key] = "not in pids"


_COND_WARN = re.compile(
    r"failed to validate condition at location (\d+)\.(\d+), disabling:\s*\n\s*(.*)")
_INFO_ROW = re.compile(r"^(\d+)\.(\d+)\s+(y|n|N)\S*\s+0x", re.M)


def _condition_verdict(h):
    """gdb parses `if` at every location and disables the ones where it
    does not parse. The verdict stays, as disabled locations; the
    condition itself is cleared, since gdb would evaluate it after the
    stop method, which evaluates `if` itself. Raises when it parses at no
    location."""
    out = gdb.execute("condition %d %s" % (h.number, h.if_expr), to_string=True) or ""
    bad = {}
    for m in _COND_WARN.finditer(out):
        if int(m.group(1)) == h.number:
            bad[int(m.group(2))] = m.group(3).strip()
    info = gdb.execute("info breakpoints %d" % h.number, to_string=True) or ""
    for m in _INFO_ROW.finditer(info):
        if int(m.group(1)) == h.number and m.group(3) == "N":
            bad.setdefault(int(m.group(2)), "condition invalid at this location")
    gdb.execute("condition %d" % h.number, to_string=True)
    locs = list(h.locations)   # gdb's numbering, of this moment
    for i, why in bad.items():
        if 1 <= i <= len(locs):
            locs[i - 1].enabled = False
            h.status[_key_of(locs[i - 1])] = "condition invalid: " + why


def _copies(rows, want):
    """A line hook in a function gdb also inlined: the function by name
    gives every copy, so a copy without code on the line gets a row too,
    and the count reads armed in N of M."""
    out = {}
    fns = {r["_fn"] for r in rows if r.get("_fn") and r.get("_inlined")}
    for fn in sorted(fns):
        name = _strip_params(fn)
        try:
            sals = list(gdb.decode_line(name)[1] or [])
        except Exception as e:
            out[name] = {"error": "%s: %s" % (type(e).__name__, e)}
            continue
        seen = {r.get("_range") for r in rows if r.get("_fn") == fn}
        armed = total = 0
        for s in sals:
            c = _copy_of(s.pc)
            if c.get("function") != fn:
                continue
            total += 1
            if c.get("range") in seen:
                armed += 1
                continue
            rows.append({"loc": None, "address": hex(int(s.pc)), "function": name,
                         "copy": c.get("copy"), "file": None, "line": None,
                         "inferiors": None,
                         "status": "not armed: no code on line %d in this copy" % want})
        out[name] = {"armed": armed, "of": total}
    return out


def _do_hook(spec):
    hid = spec.get("id")
    at = str(spec.get("at") or "")
    pids = spec.get("pids") or "all"
    try:
        old = _hooks.pop(hid, None)
        if old is not None:
            old.delete()
        if pids != "all":
            have = sorted(inf.pid for inf in gdb.inferiors() if inf.pid)
            missing = [p for p in pids if p not in have]
            if missing:
                _send({"reply": hid, "ok": False, "locations": [],
                       "error": "not attached: %s; attached: %s" % (missing, have)})
                return
        if at.startswith("signal:"):
            name = at[len("signal:"):].strip()
            bad = [k for k in ("set", "return", "exit") if spec.get(k)]
            if bad:
                _send({"reply": hid, "ok": False, "locations": [],
                       "error": "%s at a faulting instruction is not defined; "
                                "a signal hook takes if and log" % ", ".join(bad)})
                return
            h = SignalHook(hid, at, name, spec)
            if name not in _signal_hooks:
                _handle(name, True)
                _signal_hooks[name] = {}
            _signal_hooks[name][hid] = h
            _send({"reply": hid, "ok": True, "signal": name, "locations": []})
            return
        location, exit_on, qualified = _parse_at(at)
        m = _LINE_SPEC.match(location)
        want = int(m.group(2)) if m else None
        if want is not None:
            # gdb slides a line with code in no copy to the next line with
            # code, on any path: then nothing is armed and the reply says
            # where gdb would have landed and how to accept it.
            sals, exact, err = _dry_run(location, want)
            if err:
                _send({"reply": hid, "ok": False, "locations": [],
                       "error": "nothing resolved for %r: %s" % (location, err)})
                return
            if sals and not exact:
                rows = []
                for s in sals:
                    c = _copy_of(s.pc)
                    rows.append({"loc": None, "address": hex(int(s.pc)),
                                 "function": c.get("copy"), "copy": c.get("copy"),
                                 "file": s.symtab.filename if s.symtab else None,
                                 "line": s.line, "inferiors": None,
                                 "status": "not armed: no code on line %d, gdb "
                                           "slides to %d" % (want, s.line)})
                land = rows[0]
                src = _source_line(m.group(1), land["line"])
                _send({"reply": hid, "ok": False, "locations": rows,
                       "error": "line %d has no code in any copy; gdb would arm "
                                "line %d in %s%s; to accept it, hook %s:%d or *%s"
                                % (want, land["line"], land["copy"],
                                   ": `%s`" % src if src else "", m.group(1),
                                   land["line"], land["address"])})
                return
        # The breakpoint is created disarmed and armed once its locations
        # are listed; a hit in between does nothing. What gdb resolves is
        # what is armed; the agent spells `at` narrower for fewer.
        h = Hook(hid, at, spec, location, exit_on, qualified)
        h.enabled = False
        try:
            n = len(list(h.locations))
        except Exception as e:
            n = 0
        if not n:
            h.delete()
            _send({"reply": hid, "ok": False, "locations": [],
                   "error": "nothing resolved for %r" % location})
            return
        if h.if_expr:
            try:
                _condition_verdict(h)
            except Exception as e:
                rows = _clean(_table(h))
                h.delete()
                _send({"reply": hid, "ok": False, "locations": rows,
                       "error": "if parses at no location: %s" % e, **_now()})
                return
        _apply_pids(h)
        rows = _table(h)
        copies = _copies(rows, want) if want is not None else {}
        rows = _clean(rows)
        armed = [r for r in rows if r["status"] == "armed"]
        if not armed:
            h.delete()
            _send({"reply": hid, "ok": False, "locations": rows,
                   "error": "no location armed", **_now()})
            return
        counts = _count_per_inferior(armed)
        h.stop = h._stop
        h.armed = True
        h.enabled = True
        _hooks[hid] = h
        rep = {"reply": hid, "ok": True, "locations": rows, "resolved": counts,
               **_now()}
        if copies:
            rep["copies"] = copies
        _send(rep)
    except BaseException as e:   # KeyboardInterrupt: the server interrupted gdb
        _send({"reply": hid, "ok": False, "locations": [],
               "error": "%s: %s" % (type(e).__name__, e)})


def _do_unhook(hid):
    try:
        if "." in hid:
            base, _, num = hid.rpartition(".")
            h = _hooks.get(base)
            if h is None or not num.isdigit():
                raise KeyError("no hook %r" % hid)
            key = next((k for k, n in h.rows.items() if str(n) == num), None)
            if key is None:
                raise KeyError("no row %r" % hid)
            l = next((l for l in h.locations if _key_of(l) == key), None)
            if l is None:
                raise KeyError("row %r is gone: its process was replaced" % hid)
            l.enabled = False
            h.status[key] = "unhooked"
            h.map = {}
            _send({"reply": hid, "ok": True, "locations": _clean(_table(h)),
                   **_now()})
            return
        h = _hooks.pop(hid, None)
        if h is not None:
            h.delete()
            _send({"reply": hid, "ok": True})
            return
        for name, hooks in list(_signal_hooks.items()):
            if hid in hooks:
                del hooks[hid]
                if not hooks:
                    del _signal_hooks[name]
                    _handle(name, False)
                _send({"reply": hid, "ok": True})
                return
        raise KeyError("no hook %r" % hid)
    except Exception as e:
        _send({"reply": hid, "ok": False, "error": "%s: %s" % (type(e).__name__, e)})


# ---------------------------------------------------------------- commands

STOP_WAIT_S = 10       # for every thread to stop after interrupt -a
OUTPUT_CAP = 30000     # chars of a command's output kept in the reply

_cmd = None            # the Command waiting for the threads to stop


def _threads():
    """Every thread of every inferior that has a process."""
    out = []
    for inf in gdb.inferiors():
        if inf.pid:
            try:
                out.extend(inf.threads())
            except Exception:
                pass
    return out


def _stopped():
    """Global numbers of the threads that are not running."""
    s = set()
    for t in _threads():
        try:
            if not t.is_running():
                s.add(t.global_num)
        except Exception:
            pass
    return s


def _inferiors():
    return [{"inferior": inf.num, "pid": inf.pid} for inf in gdb.inferiors() if inf.pid]


def _resume_new(before):
    """Resume the threads stopped since `before`: an attach's, or the kit's
    own interrupt. A thread stopped earlier is parked by a hook for its
    action and stays. Returns the count and any error."""
    now = _stopped()
    new = now - before
    if not new:
        return 0, None
    try:
        if now == new:
            gdb.execute("continue -a &", to_string=True)
        else:
            for t in _threads():
                if t.global_num in new:
                    t.switch()
                    gdb.execute("continue &", to_string=True)
    except Exception as e:
        return len(new), "%s: %s" % (type(e).__name__, e)
    return len(new), None


_ATTACH = re.compile(r"^\s*attach\b")
_INFERIOR = re.compile(r"^\s*inferior\s+\d+")


def _attach_guard(text):
    """gdb's `attach` on an inferior that has a process kills the process
    first, its query answered yes under `confirm off`; and gdb 17.2 dies
    on a second attach in the same call, its thread state one event-loop
    turn behind."""
    lines = text.splitlines()
    att = [i for i, l in enumerate(lines) if _ATTACH.match(l)]
    if len(att) > 1:
        return ("one attach per call: gdb dies on a second attach in the same "
                "call; attach the next process in the next call")
    if att and not any(_INFERIOR.match(l) for l in lines[:att[0]]):
        try:
            live = gdb.selected_inferior().pid
        except Exception:
            live = 0
        if live:
            return ("attach on an inferior that has a process kills the process: "
                    "`add-inferior`, `inferior N`, then `attach <pid>` in one "
                    "call, N the new number `add-inferior` prints")
    return None


class Command:
    """One command from the agent, run on gdb's main thread. gdb's refusal
    because the selected thread runs stops every thread, reruns, resumes."""

    def __init__(self, cid, text):
        self.cid = cid
        self.text = text
        self.before = _stopped()
        self.infs = _inferiors()
        self.t_stop = None

    def run(self):
        global _cmd
        bad = _attach_guard(self.text)
        if bad:
            self.finish(None, bad)
            return
        try:
            out = gdb.execute(self.text, to_string=True)
        except BaseException as e:
            if isinstance(e, gdb.error) and "thread is running" in str(e) and _threads():
                self.t_stop = time.monotonic()
                try:
                    gdb.execute("interrupt -a", to_string=True)
                except Exception as e2:
                    self.finish(None, "%s; interrupt -a: %s" % (e, e2))
                    return
                _cmd = self
                threading.Thread(target=_poll, args=(self,), daemon=True).start()
                return
            self.finish(None, "%s: %s" % (type(e).__name__, e))
            return
        self.finish(out)

    def check(self, final=False):
        """Posted by _poll: rerun once no thread runs, or at the deadline."""
        global _cmd
        if _cmd is not self:
            return
        running = sum(1 for t in _threads() if t.is_running())
        if running and not final:
            return
        _cmd = None
        try:
            if gdb.selected_thread() is None:
                _threads()[0].switch()
        except Exception:
            pass
        try:
            out = gdb.execute(self.text, to_string=True)
        except BaseException as e:
            self.finish(None, "%s: %s" % (type(e).__name__, e), running)
            return
        self.finish(out, None, running)

    def finish(self, out, error=None, running=0):
        self.out, self.error, self.running = out, error, running
        self.resumed, self.rerr, self.tries, self.t_run = 0, None, 0, None
        gdb.post_event(self.settle)

    def settle(self):
        """Resume what stopped since `before`, then look again after a
        pause: an attach's threads stop once more after the first continue,
        and a continue in the attach's own event aborts."""
        n, err = _resume_new(self.before)
        self.tries += 1
        if err:
            self.rerr = err
        elif n:
            self.resumed += n
            self.rerr = None
            if self.t_run is None:
                self.t_run = time.monotonic()
        if (n or err) and self.tries < 20:
            _later(0.1, self.settle)
            return
        if _inferiors() != self.infs:   # an attach: gdb re-set every hook there
            for h in _hooks.values():
                try:
                    _apply_pids(h)
                    h.map = {}
                except Exception:
                    pass
        rep = {"reply": self.cid, "ok": self.error is None, "inferiors": _inferiors(),
               "resumed": self.resumed}
        out = self.out
        if out:
            if len(out) > OUTPUT_CAP:
                out = out[:OUTPUT_CAP] + "\n[output cut at %d chars]" % OUTPUT_CAP
            rep["output"] = out
        if self.error:
            rep["error"] = self.error
        if self.rerr:
            rep["resume_error"] = self.rerr
        if self.t_stop is not None:
            end = self.t_run or time.monotonic()
            rep["stopped_ms"] = round((end - self.t_stop) * 1000.0, 1)
            if self.running:
                rep["still_running"] = self.running
        _send(rep)


def _later(delay, fn):
    """Run fn on gdb's main thread after delay seconds."""
    def go():
        time.sleep(delay)
        gdb.post_event(fn)
    threading.Thread(target=go, daemon=True).start()


def _poll(cmd):
    end = time.monotonic() + STOP_WAIT_S
    while _cmd is cmd and time.monotonic() < end:
        time.sleep(0.02)
        gdb.post_event(cmd.check)
    gdb.post_event(lambda: cmd.check(final=True))


def _dispatch(msg):
    if "hook" in msg:
        _do_hook(msg["hook"])
    elif "unhook" in msg:
        _do_unhook(msg["unhook"])
    elif "command" in msg:
        Command(msg["command"]["id"], msg["command"]["text"]).run()
    else:
        _send({"reply": None, "ok": False, "error": "unknown message"})


def _reader(srv):
    global _conn
    conn, _ = srv.accept()
    _conn = conn
    buf = b""
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            gdb.post_event(lambda m=msg: _dispatch(m))


gdb.events.stop.connect(_on_stop)
gdb.events.exited.connect(_on_exit)
try:
    os.unlink(_SOCK)
except OSError:
    pass
_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
_srv.bind(_SOCK)
_srv.listen(1)
getattr(gdb, "Thread", threading.Thread)(
    name="cppkit", target=_reader, args=(_srv,), daemon=True).start()
print("cpp-kit listening on " + _SOCK)
