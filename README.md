# gecko-gdb-mcp

An MCP server that lets an AI agent debug Gecko, Firefox's C++ engine,
in a running Firefox through gdb, with no rebuild. The agent attaches gdb to Firefox's
processes, sets hooks on C++ functions or lines, and reads what they
record while the browser keeps running. A hook can log values, act only
when a condition holds, assign to a variable, or force a function's
return, so the agent can both observe the engine and change what it
does, on Mozilla's own CI build.

## Tools

| Tool | What it does |
|---|---|
| `attach` | Attaches one gdb to Firefox processes (the parent, each tab's content process) and opens two logs: the record log, one JSON line per hook hit, and gdb's own transcript. |
| `hook` | Arms a hook at a function name, a `file.cpp:line`, an address, a function's return or a signal. Actions: `if`, `set`, `log`, `return`. The hook fires, acts, resumes the thread and appends its record; it never stops for the agent. |
| `unhook` | Removes a hook, or one copy of it, by its handle. |
| `command` | Runs gdb commands in the attached processes: `bt`, `info locals`, `p`, `ptype`, `disassemble`, attaching further processes. |
| `docs` | The full text on each tool: the forms of a hook's location and what each costs gdb, the actions and where `set` is reliable in optimized code, the way back when gdb or Firefox dies. Agents read it before their first call. |

A hook on `PresShell::GoToAnchor` that logs two of its members, in one tab's process:

```json
{
  "at": "-qualified mozilla::PresShell::GoToAnchor",
  "pids": [33055],
  "log": ["this->mContentToScrollTo.mRawPtr",
          "this->mLastAnchorScrolledTo.mRawPtr"]
}
```

## In use

[Bug 1838577](https://bugzilla.mozilla.org/show_bug.cgi?id=1838577) is an
intermittent layout test failure: after a deferred scroll to a `#fragment`
target, the scroll position is recorded too early and the page ends up
in the wrong place. Users see it when a page in an iframe loads from the
HTTP cache.

The kit turned the rare ordering into a certain one. A hook on the
inlined code in `PresShell::DoFlushPendingNotifications` sets the
interrupted-reflow flag for exactly the flush of the anchor scroll, so
that flush skips its layout, and the failure then appeared in every
iteration. A second
hook, at the point where the proposed patch acts, simulated the fix, and
both were checked against a matrix of page loads. All of it ran on the
CI build, with no compile. The patch is
[D324918](https://phabricator.services.mozilla.com/D324918).

On [bug 479829](https://bugzilla.mozilla.org/show_bug.cgi?id=479829), a
line break inside a ligature such as "ffi", hooks in `gfxTextRun.cpp`
followed the line-breaking code: the fit test that runs for every
possible break point on the page, and the measurement of the text. The
patch is [D328111](https://phabricator.services.mozilla.com/D328111).

## Requirements

- Linux x86-64.
- gdb built with Python support; tested with gdb 17.2.
- Python 3.11 or later, and [uv](https://docs.astral.sh/uv/).
- Permission to attach to processes that are not gdb's children:
  `sudo sysctl kernel.yama.ptrace_scope=0`.

## Setting up Firefox

1. **A build with symbols.** Mozilla's CI debug build keeps its symbol
   table, and its full debug information is published beside it. From
   the Taskcluster index route
   `gecko.v2.mozilla-central.latest.firefox.linux64-debug`, download
   `target.tar.xz` and `target.crashreporter-symbols-full.tar.zst`
   (about 2 GB). The symbols archive holds two `libxul.so.dbg`; take the
   one whose ELF build-id matches the shipped `libxul.so`, and put it
   beside `libxul.so`. The artifacts expire two weeks after the build.
2. **The content sandbox off.** Set `security.sandbox.content.level` to
   `0`; the content sandbox refuses ptrace otherwise. Use a test profile
   for this.
3. **The process ids.** The parent's is `Services.appinfo.processID`, a
   tab's is `browsingContext.currentWindowGlobal.osPid`, both from a
   privileged script; `about:processes` lists them too. To attach to a
   new content process before it runs any Gecko code, start Firefox with
   `MOZ_DEBUG_CHILD_PAUSE=20`: each child prints `debug me @ <pid>` and
   waits that many seconds.

The kit was built to run beside Mozilla's
[firefox-devtools-mcp](https://github.com/mozilla/firefox-devtools-mcp),
which runs the privileged scripts that read the process ids.

The first attach takes about 11 s on the CI build while gdb reads
libxul's debug information, and gdb then holds about 3.5 GB.

## Registering the server

```json
{
  "mcpServers": {
    "cppkit": {
      "type": "stdio",
      "command": "uv",
      "args": ["run", "--project", "/path/to/gecko-gdb-mcp",
               "/path/to/gecko-gdb-mcp/server.py"]
    }
  }
}
```

## Beyond Firefox

`gdbkit.py`, the half that runs inside gdb, names nothing of Firefox.
The server around it is written for Firefox: it lets the signals Firefox
raises in normal operation pass without stopping, its timeouts are sized
for libxul, and its tool documentation is Firefox's. The smoke test
drives every tool over the real stdio server against small C++, C and
Rust programs; the build line for each is at the top of `smoke/smoke.py`.

```
cd smoke
uv run --project .. smoke.py /tmp/cppkit-smoke
```

## License

Copyright (c) 2026 Ruhollah Majdoddin. Licensed under the Mozilla Public
License 2.0, see [LICENSE](LICENSE).
