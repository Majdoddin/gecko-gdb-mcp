#!/usr/bin/env python3
# Copyright (c) 2026 Ruhollah Majdoddin
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""gecko-gdb-mcp smoke: the tools against hello, over the real stdio server.

usage: uv run --project .. smoke.py <work dir>
Prints one PASS/FAIL line per check and exits 1 on any FAIL.
Targets, built beside this file: `g++ -g -O0 -o hello hello.cpp`,
`g++ -g -O2 -o inl inl.cpp`, `gcc -g -O0 -o hello_c hello.c`,
`rustc -g -C opt-level=0 -o hello_rs hello.rs` and
`rustc -g -C opt-level=2 -o inl_rs inl.rs`.
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
WORK = Path(sys.argv[1]).resolve()
WORK.mkdir(parents=True, exist_ok=True)
RECORD = WORK / "records.jsonl"
GDBLOG = WORK / "gdb.log"
for p in (RECORD, GDBLOG):
    p.unlink(missing_ok=True)

fails = 0


def check(name, ok, detail=""):
    global fails
    fails += not ok
    print("%s %s %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)


def records():
    out = []
    try:
        for line in RECORD.read_text().splitlines():
            if line.strip():
                out.append(json.loads(line))
    except OSError:
        pass
    return out


def wait_records(pred, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        hits = [r for r in records() if pred(r)]
        if hits:
            return hits
        time.sleep(0.2)
    return [r for r in records() if pred(r)]


def result(r):
    """structured content of a call, or the error text."""
    if r.is_error:
        return {"error": "".join(getattr(c, "text", "") for c in r.content)}
    return r.structured_content


def proc_state(pid):
    try:
        with open("/proc/%d/status" % pid) as f:
            return [l.strip() for l in f
                    if l.split(":")[0] in ("State", "TracerPid", "SigPnd", "ShdPnd")]
    except OSError as e:
        return str(e)


async def main():
    out_path = WORK / "hello.out"
    hello_out = open(out_path, "wb")
    hello = subprocess.Popen([str(HERE / "hello")], stdout=hello_out,
                             stderr=subprocess.STDOUT)
    inl1 = inl2 = hc = hr = ir = None
    time.sleep(0.5)
    params = StdioServerParameters(
        command=str(KIT / ".venv" / "bin" / "python"),
        args=[str(KIT / "server.py")])
    try:
        async with stdio_client(params, errlog=open(WORK / "server.err", "w")) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = await s.list_tools()
                names = sorted(t.name for t in tools.tools)
                check("tools", names == ["attach", "command", "docs", "hook", "unhook"], names)
                # the client hands an agent 2048 chars of a description, then cuts
                long = [(t.name, k, len(d)) for t in tools.tools
                        for k, d in [("", t.description or "")] + [
                            (p, v.get("description", "")) for p, v in
                            ((getattr(t, "inputSchema", None) or t.input_schema)
                             .get("properties", {})).items()]
                        if len(d) > 2000]
                check("every description under the client's cut", not long, long)
                by_name = {t.name: t for t in tools.tools}

                def schema(t):
                    return (getattr(t, "inputSchema", None) or t.input_schema).get("properties", {})

                props = schema(by_name["hook"])
                check("hook schema", set(props) == {"at", "pids", "if", "set", "log", "return", "exit"},
                      sorted(props))
                documented = ["attach", "hook", "unhook", "command"]
                missing = [n for n in documented
                           if "docs('%s')" % n not in (by_name[n].description or "")]
                check("every brief points to docs", not missing
                      and "docs('hook')" in props["at"]["description"], missing)
                tool_schema = schema(by_name["docs"])["tool"]
                enum = tool_schema.get("enum") or next(
                    (a["enum"] for a in tool_schema.get("anyOf", []) if "enum" in a), [])
                check("docs names the tools", sorted(enum) == sorted(documented), tool_schema)
                r = await s.call_tool("docs", {"tool": "hook"})
                text = "".join(getattr(c, "text", "") for c in r.content)
                check("docs hands hook over whole", not r.is_error
                      and "in the frame that hit" in text and "MOZ_ReportCrash" in text
                      and "costs as a name" in text and "$n++ < 1" in text
                      and "void" in text, text[:200])
                r = await s.call_tool("docs", {})
                text = "".join(getattr(c, "text", "") for c in r.content)
                check("docs without a tool hands over all four", not r.is_error
                      and all("# %s\n" % n in text for n in documented), text[:200])

                res = result(await s.call_tool("unhook", {"handle": "h1"}))
                check("unhook before attach is an error",
                      "not attached" in json.dumps(res), res)

                t0 = time.time()
                res = result(await s.call_tool(
                    "attach", {"pids": [hello.pid], "record_log": str(RECORD),
                               "gdb_log": str(GDBLOG)}))
                check("attach", res.get("inferiors", [{}])[0].get("pid") == hello.pid
                      and not res.get("stopped_threads"),
                      "%.1fs %s" % (time.time() - t0, json.dumps(res)[:200]))

                # log hook: values in the frame that hit
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step(int)", "log": ["x", "this->counter"]}))
                h_log = res.get("handle")
                check("log hook armed", res.get("armed") and len(res["locations"]) == 1, res)
                check("reply carries resolve_s", isinstance(res.get("resolve_s"), (int, float)),
                      res.get("resolve_s"))
                hits = wait_records(lambda r: r.get("hook") == h_log and "values" in r)
                check("log hook records", bool(hits) and "x" in hits[0]["values"]
                      and hits[0].get("pid") == hello.pid
                      and hits[0]["where"].get("function", "").startswith("Obj::step"),
                      json.dumps(hits[:1])[:300])

                # exit hook: return_value and this pinned at entry
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step(int), exit", "log": ["this->last"]}))
                h_exit = res.get("handle")
                check("exit hook armed", bool(res.get("armed")), res)
                hits = wait_records(lambda r: r.get("hook") == h_exit and r.get("exit") is True)
                check("exit hook records", bool(hits) and hits[0].get("return_value") not in (None, "")
                      and not str(hits[0]["values"].get("this->last", "")).startswith("error"),
                      json.dumps(hits[:1])[:300])
                await s.call_tool("unhook", {"handle": h_exit})

                # if hook: only selected occurrences
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step(int)", "if": "x % 3 == 0", "log": ["x"]}))
                h_if = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_if and "values" in r, 2.0)
                check("if hook selects", bool(hits) and all(
                    int(r["values"]["x"]) % 3 == 0 for r in hits), json.dumps(hits[:2])[:200])
                await s.call_tool("unhook", {"handle": h_if})

                # if with a bad expression: an error record, not silence
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step(int)", "if": "nosuch->member", "log": ["x"]}))
                check("bad if refused at arming", not res.get("armed")
                      and "if parses at no location" in res.get("error", "")
                      and "No symbol" in res.get("error", ""), json.dumps(res)[:300])

                # an acting hook arms every location gdb resolves: bare step has several
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "step", "set": "this->counter = 0", "log": ["x"]}))
                h_two = res.get("handle")
                check("acting hook armed at several locations",
                      res.get("armed") and (res.get("resolved_per_inferior") or {}).get("1", 0) > 1
                      and len(res.get("locations") or []) > 1, json.dumps(res)[:300])
                lines = lambda h: {r["where"].get("line") for r in records()
                                   if r.get("hook") == h and r.get("set")}
                for ln in (19, 14):
                    wait_records(lambda r: r.get("hook") == h_two and r.get("set")
                                 and r["where"].get("line") == ln, 3.0)
                check("both overloads act", {14, 19} <= lines(h_two), sorted(lines(h_two), key=str))
                await s.call_tool("unhook", {"handle": h_two})

                # -qualified: gdb's keyword, overloads still both arm
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "-qualified Obj::step", "log": ["x"]}))
                h_q = res.get("handle")
                check("-qualified arms both overloads", res.get("armed") and len(res["locations"]) == 2, res)
                await s.call_tool("unhook", {"handle": h_q})
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "-qualified Obj::step", "set": "this->counter = 0"}))
                h_q2 = res.get("handle")
                check("-qualified acting hook armed at two",
                      res.get("armed") and (res.get("resolved_per_inferior") or {}).get("1") == 2, res)
                for ln in (19, 14):
                    wait_records(lambda r: r.get("hook") == h_q2 and r.get("set")
                                 and r["where"].get("line") == ln, 3.0)
                check("-qualified both overloads act", {14, 19} <= lines(h_q2), sorted(lines(h_q2), key=str))
                await s.call_tool("unhook", {"handle": h_q2})

                # file:line names one location for an acting hook
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello.cpp:14", "set": "this->counter = 0", "log": ["x"]}))
                h_line = res.get("handle")
                check("file:line acting hook armed", res.get("armed") and len(res["locations"]) == 1, res)
                hits = wait_records(lambda r: r.get("hook") == h_line and r.get("set"))
                check("file:line hook records", bool(hits) and "x" in hits[0]["values"], json.dumps(hits[:1])[:200])
                await s.call_tool("unhook", {"handle": h_line})

                # set hook
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step(int)", "set": "this->counter = 0",
                             "log": ["this->counter"]}))
                h_set = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_set and r.get("set"))
                check("set hook", bool(hits) and hits[0]["values"]["this->counter"] == "0", json.dumps(hits[:1])[:200])
                await s.call_tool("unhook", {"handle": h_set})

                # a convenience variable assigned in an action is a snapshot, rebound each hit
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step(int)", "log": ["$last = x", "$last", "x"]}))
                h_cv = res.get("handle")
                wait_records(lambda r: r.get("hook") == h_cv and r.get("values"))
                time.sleep(0.6)
                cv = [r["values"] for r in records() if r.get("hook") == h_cv and r.get("values")][:2]
                check("convenience assignment rebinds each hit",
                      len(cv) == 2 and all(v["$last"] == v["x"] == v["$last = x"] for v in cv)
                      and cv[0]["x"] != cv[1]["x"], json.dumps(cv)[:300])
                await s.call_tool("unhook", {"handle": h_cv})

                # return hook: body skipped, caller sees the value
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step(int)", "return": "-7"}))
                h_ret = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_ret and r.get("returned"))
                check("return hook", bool(hits) and not hits[0].get("error"), json.dumps(hits[:1])[:200])
                await s.call_tool("unhook", {"handle": h_ret})
                time.sleep(0.6)
                hello_out.flush()
                out = (WORK / "hello.out").read_text()
                check("caller saw -7", "-> -7 " in out, out.splitlines()[-3:])

                # signal hook: stops for the hit, resumes itself, passes on
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "signal:SIGPIPE", "log": ["$_siginfo.si_signo"]}))
                h_sig = res.get("handle")
                check("signal hook armed", res.get("armed") and res.get("signal") == "SIGPIPE", res)
                hits = wait_records(lambda r: r.get("hook") == h_sig and r.get("signal"), 3.0)
                check("signal hook records", bool(hits) and hits[0].get("backtrace")
                      and hits[0]["values"].get("$_siginfo.si_signo") == "13",
                      json.dumps(hits[:1])[:300])
                errs = [r for r in records() if r.get("hook") == h_sig and "error" in r]
                check("signal resume without error", not errs, json.dumps(errs[:1])[:200])
                await s.call_tool("unhook", {"handle": h_sig})
                time.sleep(1.2)
                n1 = len((WORK / "hello.out").read_text().splitlines())
                time.sleep(1.0)
                n2 = len((WORK / "hello.out").read_text().splitlines())
                check("hello still ticking after unhook", n2 > n1, (n1, n2))
                # signal hooks of two kinds on the log hook still armed
                check("log hook still armed",
                      bool(wait_records(lambda r: r.get("hook") == h_log and r.get("t", 0) > time.time() - 1.5, 2.0)))
                # command: gdb's CLI, output verbatim, threads running throughout
                res = result(await s.call_tool("command", {"command": "info threads"}))
                check("command runs while running", res.get("ok") and "running" in res.get("output", "")
                      and "stopped_ms" not in res and res.get("resumed") == 0, json.dumps(res)[:300])
                res = result(await s.call_tool("command", {"command": "thread 1.1\nbt"}))
                check("frame command stops, runs, resumes", res.get("ok") and "main" in res.get("output", "")
                      and isinstance(res.get("stopped_ms"), (int, float)) and res.get("resumed") == 1
                      and not res.get("still_running"), json.dumps(res)[:400])
                time.sleep(0.6)
                n1 = len(out_path.read_text().splitlines())
                time.sleep(0.8)
                n2 = len(out_path.read_text().splitlines())
                check("hello ticking after the stopped command", n2 > n1, (n1, n2))
                res = result(await s.call_tool("command", {"command": "p nosuchsymbol"}))
                check("gdb's refusal is the error", not res.get("ok") and "No symbol" in res.get("error", "")
                      and res.get("resumed") == 0, res)
                res = result(await s.call_tool("command", {"command": "info breakpoints\ncontinue &"}))
                check("execution command refused by the kit", "execution is the kit's" in json.dumps(res), res)

                # kill, then a new process attached through command: the hooks survive
                res = result(await s.call_tool("command", {"command": "kill"}))
                time.sleep(0.5)
                check("kill", res.get("ok") and hello.poll() is not None and res.get("inferiors") == [],
                      json.dumps(res)[:200])
                out_path = WORK / "hello2.out"
                hello_out = open(out_path, "wb")
                hello = subprocess.Popen([str(HERE / "hello")], stdout=hello_out,
                                         stderr=subprocess.STDOUT)
                time.sleep(0.5)
                t0 = time.time()
                res = result(await s.call_tool("command", {"command": "attach %d" % hello.pid}))
                check("attach through command", res.get("ok")
                      and res.get("inferiors") == [{"inferior": 1, "pid": hello.pid}]
                      and res.get("resumed", 0) >= 1 and not res.get("resume_error")
                      and not res.get("stopped_threads"),
                      "%.1fs %s" % (time.time() - t0, json.dumps(res)[:300]))
                hits = wait_records(lambda r: r.get("hook") == h_log and r.get("pid") == hello.pid
                                    and "values" in r, 4.0)
                check("hook survives the re-attach", bool(hits), json.dumps(hits[:1])[:200])
                time.sleep(1.0)
                n1 = len(out_path.read_text().splitlines())
                time.sleep(1.0)
                n2 = len(out_path.read_text().splitlines())
                check("new hello ticking through SIGPIPE", n2 > n1, (n1, n2))
                res = result(await s.call_tool("unhook", {"handle": h_log}))
                check("unhook", res.get("removed") is True, res)

                # a line with code nowhere: refused, with where gdb would slide
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello.cpp:18", "log": ["x"]}))
                check("line between functions: gdb's refusal in the error", not res.get("armed")
                      and res.get("error", "").startswith("nothing resolved for 'hello.cpp:18': ")
                      and len(res["error"]) > 45, json.dumps(res)[:300])

                # if at the bare name: y exists in one overload only; gdb's verdict per row
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "step", "if": "y == 0", "log": ["x"]}))
                h_y = res.get("handle")
                rows = res.get("locations") or []
                st = {r["line"]: r["status"] for r in rows}
                check("if parsed per location", res.get("armed") and st.get(19) == "armed"
                      and str(st.get(14, "")).startswith("condition invalid")
                      and "No symbol" in str(st.get(14, "")) and rows and rows[0].get("loc"),
                      json.dumps(res)[:400])
                hits = wait_records(lambda r: r.get("hook") == h_y and "values" in r, 3.0)
                check("hits only where it parsed", bool(hits)
                      and all(r["where"]["line"] == 19 for r in hits)
                      and all(r.get("loc") and r.get("copy") == "Obj::step" for r in hits),
                      json.dumps(hits[:2])[:300])
                await s.call_tool("unhook", {"handle": h_y})

                # one row unhooked: the other copy still fires
                res = result(await s.call_tool("hook", {"pids": "all", "at": "step", "log": ["x"]}))
                h_rows = res.get("handle")
                row19 = [r["loc"] for r in res.get("locations") or [] if r["line"] == 19][0]
                res = result(await s.call_tool("unhook", {"handle": row19}))
                check("unhook one row", res.get("removed") and any(
                    r["status"] == "unhooked" and r["loc"] == row19
                    for r in res.get("locations") or []), json.dumps(res)[:300])
                t_mark = time.time()
                time.sleep(1.5)
                late = [r for r in records() if r.get("hook") == h_rows and "values" in r
                        and r["t"] > t_mark]
                check("unhooked row silent, the other fires", bool(late)
                      and all(r["where"]["line"] == 14 for r in late), json.dumps(late[:2])[:300])
                await s.call_tool("unhook", {"handle": h_rows})
                res = result(await s.call_tool("hook", {"pids": [999999], "at": "step", "log": ["x"]}))
                check("pid not attached is an error", not res.get("armed")
                      and "not attached" in res.get("error", ""), json.dumps(res)[:200])

                # inl, built -O2: fold inlined into pos and negv
                inl_out = open(WORK / "inl.out", "wb")
                inl1 = subprocess.Popen([str(HERE / "inl")], stdout=inl_out, stderr=subprocess.STDOUT)
                # inl2 without ASLR: its base is the lowest, so gdb sorts its
                # locations first when it is attached and renumbers the others
                inl2 = subprocess.Popen(["setarch", os.uname().machine, "-R", str(HERE / "inl")],
                                        stdout=inl_out, stderr=subprocess.STDOUT)
                time.sleep(0.5)
                res = result(await s.call_tool("command", {"command": "attach %d" % inl1.pid}))
                check("bare attach on a live inferior refused", not res.get("ok")
                      and "kills the process" in res.get("error", ""), json.dumps(res)[:200])
                res = result(await s.call_tool(
                    "command", {"command": "add-inferior\ninferior 2\nattach %d\nadd-inferior\ninferior 3\nattach %d" % (inl1.pid, inl2.pid)}))
                check("two attaches in one call refused", not res.get("ok")
                      and "one attach per call" in res.get("error", ""), json.dumps(res)[:200])
                res = result(await s.call_tool(
                    "command", {"command": "add-inferior\ninferior 2\nattach %d" % inl1.pid}))
                check("inl attached through command as inferior 2", res.get("ok")
                      and len(res.get("inferiors") or []) == 2 and res.get("resumed", 0) >= 1
                      and not res.get("resume_error"), json.dumps(res)[:300])
                res = result(await s.call_tool("hook", {"pids": "all", "at": "inl.cpp:12", "log": ["v"]}))
                h_both = res.get("handle")
                copies = {r["copy"] for r in res.get("locations") or []}
                check("line in both inlined copies, call sites named", res.get("armed")
                      and copies == {"inlined into pos at inl.cpp:15", "inlined into negv at inl.cpp:17"}
                      and (res.get("copies") or {}).get("fold") == {"armed": 2, "of": 2},
                      json.dumps(res)[:500])
                hits = wait_records(lambda r: r.get("hook") == h_both and "values" in r, 3.0)
                check("record names the copy", bool(hits)
                      and str(hits[0].get("copy")).startswith("inlined into"), json.dumps(hits[:1])[:300])
                await s.call_tool("unhook", {"handle": h_both})
                res = result(await s.call_tool("hook", {"pids": "all", "at": "inl.cpp:9", "log": ["v"]}))
                rows = res.get("locations") or []
                check("line in one copy: the other listed unarmed", res.get("armed")
                      and (res.get("copies") or {}).get("fold") == {"armed": 1, "of": 2}
                      and [r["status"] for r in rows if str(r["copy"]).startswith("inlined into negv")] == ["armed"]
                      and any(str(r["copy"]).startswith("inlined into pos")
                              and r["status"].startswith("not armed: no code on line 9") for r in rows),
                      json.dumps(res)[:500])
                await s.call_tool("unhook", {"handle": res.get("handle")})
                res = result(await s.call_tool("hook", {"pids": "all", "at": "inl.cpp:11", "log": ["v"]}))
                check("blank line inside an inlined function refused", not res.get("armed")
                      and "line 11 has no code" in res.get("error", "")
                      and "line 12" in res.get("error", ""), json.dumps(res)[:300])

                # a third process: gdb re-sets the hook, sorts its locations
                # by address and renumbers them; the rows keep their ids
                res = result(await s.call_tool("hook", {"pids": "all", "at": "pos", "log": ["i"]}))
                h_keep = res.get("handle")
                check("hook before the attach: one row", [(r["loc"], r["inferior"], r["status"])
                      for r in res.get("locations") or []] == [(h_keep + ".1", 2, "armed")],
                      json.dumps(res)[:300])
                res = result(await s.call_tool(
                    "command", {"command": "add-inferior\ninferior 3\nattach %d" % inl2.pid}))
                check("second inl attached as inferior 3", res.get("ok")
                      and len(res.get("inferiors") or []) == 3, json.dumps(res)[:300])
                res = result(await s.call_tool("command", {"command": "info breakpoints"}))
                order = re.findall(r"^\d+\.(\d+)\s+y\s+0x\S+ in pos\(int\) at \S+ inf (\d+)",
                                   res.get("output", ""), re.M)
                check("gdb sorted the new process first", order == [("1", "3"), ("2", "2")], order)
                res = result(await s.call_tool("unhook", {"handle": h_keep + ".1"}))
                check("row ids held across the attach", res.get("removed")
                      and [(r["loc"], r["inferior"], r["status"]) for r in res.get("locations") or []]
                      == [(h_keep + ".1", 2, "unhooked"), (h_keep + ".2", 3, "armed")],
                      json.dumps(res)[:400])
                time.sleep(0.3)   # hits of row 1 from before the unhook are older than t0
                t0 = time.time()
                wait_records(lambda r: r.get("hook") == h_keep and r.get("t", 0) > t0, 3.0)
                time.sleep(0.3)
                hits = {(r.get("pid"), r.get("loc")) for r in records()
                        if r.get("hook") == h_keep and "values" in r and r.get("t", 0) > t0}
                check("the unhooked row silent, the new row fires under its id",
                      hits == {(inl2.pid, h_keep + ".2")}, hits)
                await s.call_tool("unhook", {"handle": h_keep})
                res = result(await s.call_tool("hook", {"pids": [inl2.pid], "at": "pos", "log": ["i"]}))
                h_p = res.get("handle")
                st = {(r["pid"], r["status"]) for r in res.get("locations") or []}
                check("pid list arms that process only", res.get("armed")
                      and st == {(inl1.pid, "not in pids"), (inl2.pid, "armed")}
                      and res.get("resolved_per_inferior") == {"1": 0, "2": 0, "3": 1},
                      (sorted(st, key=str), res.get("resolved_per_inferior"), json.dumps(res)[:300]))
                wait_records(lambda r: r.get("hook") == h_p and "values" in r, 3.0)
                time.sleep(0.5)
                pids_hit = {r.get("pid") for r in records() if r.get("hook") == h_p and "values" in r}
                check("hits from that process only", pids_hit == {inl2.pid}, pids_hit)
                await s.call_tool("unhook", {"handle": h_p})
                res = result(await s.call_tool("hook", {"pids": "all", "at": "pos", "log": ["i"]}))
                check("all arms both processes", res.get("armed")
                      and res.get("resolved_per_inferior") == {"1": 0, "2": 1, "3": 1},
                      (res.get("resolved_per_inferior"), [(r["pid"], r["status"], r["copy"]) for r in res.get("locations") or []]))
                await s.call_tool("unhook", {"handle": res.get("handle")})

                # a process dies while running: an exited record, its rows gone
                # with the pid it had, the inferior list without it
                inl1.kill()
                inl1.wait()
                ex = wait_records(lambda r: r.get("event") == "exited"
                                  and r.get("pid") == inl1.pid, 3.0)
                check("exited record for the killed process", bool(ex)
                      and ex[0].get("inferior") == 2, json.dumps(ex[:1])[:200])
                res = result(await s.call_tool("hook", {"pids": "all", "at": "pos", "log": ["i"]}))
                st = {(r["inferior"], r["pid"], r["status"]) for r in res.get("locations") or []}
                check("dead process rows gone with its pid", res.get("armed")
                      and st == {(2, inl1.pid, "gone"), (3, inl2.pid, "armed")}
                      and res.get("resolved_per_inferior") == {"1": 0, "3": 1},
                      (sorted(st, key=str), res.get("resolved_per_inferior")))
                await s.call_tool("unhook", {"handle": res.get("handle")})
                res = result(await s.call_tool("hook", {"pids": [inl1.pid], "at": "pos", "log": ["i"]}))
                check("dead pid in pids is an error", not res.get("armed")
                      and "not attached" in res.get("error", ""), json.dumps(res)[:200])
                res = result(await s.call_tool("command", {"command": "info inferiors"}))
                check("inferiors after the death are the live ones",
                      [i["pid"] for i in res.get("inferiors") or []] == [hello.pid, inl2.pid],
                      res.get("inferiors"))

                # C target: the same kit on a C program, a further inferior
                def outn(path, since=0):
                    return path.read_text(errors="replace").splitlines()[since:]

                def silent(h, secs=1.2):
                    time.sleep(0.3)
                    mark = time.time()
                    time.sleep(secs)
                    return [r for r in records() if r.get("hook") == h and r.get("t", 0) > mark]

                hc_path = WORK / "hello_c.out"
                hc = subprocess.Popen([str(HERE / "hello_c")], stdout=open(hc_path, "wb"),
                                      stderr=subprocess.STDOUT)
                time.sleep(0.5)
                res = result(await s.call_tool(
                    "command", {"command": "add-inferior\ninferior 4\nattach %d" % hc.pid}))
                check("C: hello_c attached through command as inferior 4", res.get("ok")
                      and {"inferior": 4, "pid": hc.pid} in (res.get("inferiors") or [])
                      and res.get("resumed", 0) >= 1 and not res.get("resume_error"),
                      json.dumps(res)[:300])
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "obj_step", "log": ["x", "o->counter"]}))
                h_c = res.get("handle")
                rows = res.get("locations") or []
                check("C: hook by name, the row names the plain C function", res.get("armed")
                      and [(r["function"], r["copy"], r["pid"]) for r in rows]
                      == [("obj_step", "obj_step", hc.pid)], json.dumps(res)[:300])
                hits = wait_records(lambda r: r.get("hook") == h_c and "values" in r)
                check("C: log hook carries values", bool(hits) and hits[0].get("pid") == hc.pid
                      and hits[0]["where"].get("function") == "obj_step"
                      and hits[0]["values"]["x"].lstrip("-").isdigit()
                      and hits[0]["values"]["o->counter"].lstrip("-").isdigit(),
                      json.dumps(hits[:1])[:300])
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "obj_step", "if": "x % 2 == 1", "log": ["x"]}))
                h_ci = res.get("handle")
                wait_records(lambda r: r.get("hook") == h_ci and "values" in r, 2.0)
                time.sleep(0.6)
                hits = [r for r in records() if r.get("hook") == h_ci and "values" in r]
                check("C: if hits only odd x", len(hits) >= 2
                      and all(int(r["values"]["x"]) % 2 == 1 for r in hits),
                      [r["values"]["x"] for r in hits][:6])
                await s.call_tool("unhook", {"handle": h_ci})
                n0 = len(outn(hc_path))
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "obj_step", "set": "o->counter = 0",
                             "log": ["o->counter"]}))
                h_cs = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_cs and r.get("set"))
                time.sleep(0.6)
                await s.call_tool("unhook", {"handle": h_cs})
                reset = [l for l in outn(hc_path, n0)
                         if (lambda m: m and m[1] == m[2])(re.match(r"tick (\d+) -> (-?\d+) ", l))]
                check("C: set o->counter = 0 seen in stdout", bool(hits)
                      and hits[0].get("set") == "o->counter = 0"
                      and hits[0]["values"]["o->counter"] == "0" and bool(reset),
                      (json.dumps(hits[:1])[:200], reset[:2]))
                n0 = len(outn(hc_path))
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "obj_step", "return": "42"}))
                h_cr = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_cr and r.get("returned"))
                time.sleep(0.6)
                await s.call_tool("unhook", {"handle": h_cr})
                new = outn(hc_path, n0)
                check("C: return 42 seen in stdout", bool(hits) and not hits[0].get("error")
                      and any("-> 42 " in l for l in new),
                      (json.dumps(hits[:1])[:200], new[:3]))
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello.c:12", "log": ["x"]}))
                h_cl = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_cl and "values" in r)
                check("C: hook by line hello.c:12 resolves and hits", res.get("armed")
                      and [(r["line"], r["function"]) for r in res.get("locations") or []]
                      == [(12, "obj_step")] and bool(hits) and hits[0]["where"].get("line") == 12,
                      (json.dumps(res)[:200], json.dumps(hits[:1])[:200]))
                await s.call_tool("unhook", {"handle": h_cl})
                res = result(await s.call_tool("unhook", {"handle": h_c}))
                late = silent(h_c)
                check("C: unhook silences", res.get("removed") is True and not late,
                      (res, len(late)))

                # Rust target: name lookup, parser, return and printers change
                hr_path = WORK / "hello_rs.out"
                hr = subprocess.Popen([str(HERE / "hello_rs")], stdout=open(hr_path, "wb"),
                                      stderr=subprocess.STDOUT)
                time.sleep(0.5)
                res = result(await s.call_tool(
                    "command", {"command": "add-inferior\ninferior 5\nattach %d" % hr.pid}))
                check("Rust: hello_rs attached through command as inferior 5", res.get("ok")
                      and {"inferior": 5, "pid": hr.pid} in (res.get("inferiors") or [])
                      and res.get("resumed", 0) >= 1 and not res.get("resume_error"),
                      json.dumps(res)[:300])
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "Obj::step", "log": ["x"]}))
                pids_r = {r["pid"] for r in res.get("locations") or []}
                check("Rust: Obj::step without the crate resolves in hello (C++) only",
                      pids_r == {hello.pid}, (sorted(pids_r), json.dumps(res)[:200]))
                if res.get("handle"):
                    await s.call_tool("unhook", {"handle": res["handle"]})
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello::Obj::step", "log": ["x", "self.counter"]}))
                h_r = res.get("handle")
                rows = res.get("locations") or []
                check("Rust: hook by crate-qualified hello::Obj::step, one row", res.get("armed")
                      and len(rows) == 1 and rows[0]["pid"] == hr.pid
                      and rows[0]["copy"] == "hello::Obj::step"
                      and re.fullmatch(r"_ZN5hello3Obj4step17h[0-9a-f]{16}E", rows[0]["function"] or ""),
                      "function %r copy %r" % (rows[0].get("function"), rows[0].get("copy")) if rows
                      else json.dumps(res)[:300])
                hits = wait_records(lambda r: r.get("hook") == h_r and "values" in r)
                check("Rust: log x, self.counter carries values", bool(hits)
                      and hits[0]["where"].get("function") == "hello::Obj::step"
                      and hits[0]["values"]["x"].lstrip("-").isdigit()
                      and hits[0]["values"]["self.counter"].lstrip("-").isdigit(),
                      json.dumps(hits[:1])[:300])
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello::Obj::step", "if": "x % 2 == 1", "log": ["x"]}))
                h_ri = res.get("handle")
                wait_records(lambda r: r.get("hook") == h_ri and "values" in r, 2.0)
                time.sleep(0.6)
                hits = [r for r in records() if r.get("hook") == h_ri and "values" in r]
                errs = [r for r in records() if r.get("hook") == h_ri and "error" in r]
                check("Rust: if x % 2 == 1 hits only odd x", res.get("armed") and len(hits) >= 2
                      and not errs and all(int(r["values"]["x"]) % 2 == 1 for r in hits),
                      ([r["values"]["x"] for r in hits][:6], json.dumps(errs[:1])[:200],
                       json.dumps(res)[:200]))
                await s.call_tool("unhook", {"handle": h_ri})
                n0 = len(outn(hr_path))
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello::Obj::step", "set": "self.counter = 0",
                             "log": ["self.counter"]}))
                h_rs = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_rs and r.get("set"))
                time.sleep(0.6)
                await s.call_tool("unhook", {"handle": h_rs})
                reset = [l for l in outn(hr_path, n0)
                         if (lambda m: m and m[1] == m[2])(re.match(r"tick (\d+) -> (-?\d+) ", l))]
                check("Rust: set self.counter = 0 seen in stdout", bool(hits)
                      and hits[0].get("set") == "self.counter = 0"
                      and hits[0]["values"]["self.counter"] == "0" and bool(reset),
                      (json.dumps(hits[:1])[:200], reset[:2]))
                n0 = len(outn(hr_path))
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello::Obj::step", "return": "42"}))
                h_rr = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_rr and r.get("returned"))
                time.sleep(0.6)
                await s.call_tool("unhook", {"handle": h_rr})
                new = outn(hr_path, n0)
                check("Rust: return 42 seen in stdout", bool(hits) and not hits[0].get("error")
                      and any("-> 42 " in l for l in new),
                      (json.dumps(hits[:1])[:200], new[:3]))
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello::Obj::step", "log": ["self.name", "self.seen"]}))
                h_rp = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_rp and "values" in r)
                v = hits[0]["values"] if hits else {}
                await s.call_tool("unhook", {"handle": h_rp})
                check("Rust: String and Vec raw without printers",
                      str(v.get("self.name", "")).startswith("alloc::string::String {vec: alloc::vec::Vec<u8")
                      and "len: 5}" in v.get("self.name", "") and "pointer: 0x" in v.get("self.name", "")
                      and str(v.get("self.seen", "")).startswith("alloc::vec::Vec<i32")
                      and "len: 3}" in v.get("self.seen", ""), json.dumps(v))
                rust_etc = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True,
                                          text=True).stdout.strip() + "/lib/rustlib/etc"
                res = result(await s.call_tool("command", {
                    "command": "inferior 5\nsource %s/gdb_load_rust_pretty_printers.py" % rust_etc}))
                ok_load = res.get("ok")
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello::Obj::step", "log": ["self.name", "self.seen"]}))
                h_rp = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_rp and "values" in r)
                v = hits[0]["values"] if hits else {}
                await s.call_tool("unhook", {"handle": h_rp})
                check("Rust: printers loaded through command render String and Vec", ok_load
                      and v.get("self.name") == '"smoke"'
                      and re.fullmatch(r"Vec\(size=3\) = \{-?\d+, -?\d+, -?\d+\}", v.get("self.seen", "")),
                      json.dumps(v))
                res = result(await s.call_tool(
                    "hook", {"pids": "all", "at": "hello.rs:18", "log": ["x"]}))
                h_rl = res.get("handle")
                hits = wait_records(lambda r: r.get("hook") == h_rl and "values" in r)
                check("Rust: hook by line hello.rs:18 resolves and hits", res.get("armed")
                      and [r["line"] for r in res.get("locations") or []] == [18]
                      and bool(hits) and hits[0]["where"].get("line") == 18,
                      (json.dumps(res)[:300], json.dumps(hits[:1])[:200]))
                await s.call_tool("unhook", {"handle": h_rl})

                ir = subprocess.Popen([str(HERE / "inl_rs")], stdout=open(WORK / "inl_rs.out", "wb"),
                                      stderr=subprocess.STDOUT)
                time.sleep(0.5)
                res = result(await s.call_tool(
                    "command", {"command": "add-inferior\ninferior 6\nattach %d" % ir.pid}))
                check("Rust: inl_rs attached as inferior 6", res.get("ok")
                      and {"inferior": 6, "pid": ir.pid} in (res.get("inferiors") or []),
                      json.dumps(res)[:300])
                res = result(await s.call_tool("hook", {"pids": "all", "at": "inl.rs:14", "log": ["v"]}))
                h_ri2 = res.get("handle")
                copies = {r["copy"] for r in res.get("locations") or []}
                check("Rust: line in both inlined copies of fold, call sites named", res.get("armed")
                      and copies == {"inlined into inl::pos at inl.rs:18",
                                     "inlined into inl::negv at inl.rs:21"}
                      and (res.get("copies") or {}).get("inl::fold") == {"armed": 2, "of": 2},
                      json.dumps(res)[:600])
                hits = wait_records(lambda r: r.get("hook") == h_ri2 and "values" in r, 3.0)
                check("Rust: inlined record names the copy", bool(hits)
                      and str(hits[0].get("copy")).startswith("inlined into inl::"),
                      json.dumps(hits[:1])[:300])
                res = result(await s.call_tool("unhook", {"handle": h_ri2}))
                late = silent(h_ri2)
                res2 = result(await s.call_tool("unhook", {"handle": h_r}))
                late2 = silent(h_r)
                check("Rust: unhook silences", res.get("removed") is True and not late
                      and res2.get("removed") is True and not late2, (len(late), len(late2)))
                res = result(await s.call_tool("command", {"command": "inferior 5\nkill"}))
                time.sleep(0.5)
                check("Rust: kill through the kit", res.get("ok") and hr.poll() is not None
                      and hr.pid not in [i["pid"] for i in res.get("inferiors") or []]
                      and hc.pid in [i["pid"] for i in res.get("inferiors") or []],
                      json.dumps(res)[:300])

                gdb_text = GDBLOG.read_text(errors="replace")
                check("transcript has signal lines", "SIGPIPE" in gdb_text)
                check("no python traceback in transcript", "Traceback" not in gdb_text,
                      [l for l in gdb_text.splitlines() if "Error" in l][:3])
    finally:
        time.sleep(0.5)
        alive = hello.poll() is None
        check("hello alive after server exit", alive)
        if alive:
            time.sleep(0.5)
            n1 = len(out_path.read_text().splitlines())
            time.sleep(0.7)
            n2 = len(out_path.read_text().splitlines())
            check("hello ticking after detach", n2 > n1, (n1, n2, proc_state(hello.pid)))
        hello.kill()
        for p in (inl1, inl2, hc, hr, ir):
            if p is not None:
                p.kill()


asyncio.run(main())
print("records:", len(records()), "fails:", fails)
sys.exit(1 if fails else 0)
