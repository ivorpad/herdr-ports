# herdr-ports

A [Herdr](https://herdr.dev) plugin. One popup that lists every listening port,
tells you what is actually behind it, and lets you kill it or open it.

```
 ● Open ports                                  57 ports · TCP listening · by mem ↓

  PORT     WHAT                    CPU    MEM    PID    URL                      USER
▌ 9222     Google Chrome           1.5    323M   84553  http://127.0.0.1:9222    ivor
  18789    .openclaw · index.js    0.6    148M   1975   http://127.0.0.1:18789   ivor
  5178     linear-recreate · vite  0.1    15M    30022  http://127.0.0.1:5178    ivor
  17500 +2 Dropbox                 ·      96M    2666   http://127.0.0.1:17500   ivor

  ↑↓/jk move   enter open   x kill   s sort   / filter   u udp   q quit
```

## Why

`lsof -i` answers with `node`, `python3.12`, `beam.smp`, `bun`. Six rows that look
identical, none of which tells you which project you are about to kill.

This resolves each port to the project behind it, using the process working
directory and the script it is running, so `beam.smp` reads `relay` and `node`
reads `linear-recreate · vite`. Then it adds the two things you open a port list
for in the first place: killing whatever is hogging the machine, and visiting the
one you were looking for.

## Install

```bash
herdr plugin install ivorpad/herdr-ports
```

Needs Herdr 0.7.5 or newer and `python3` (3.7+). Reads ports through `lsof`, or
through `ss` and `/proc` on a Linux box without it. macOS and Linux, no build
step, no Python dependencies.

Open it from a key by adding this to `~/.config/herdr/config.toml`, then reloading
the config (`prefix+shift+r` by default):

```toml
[[keys.command]]
key = "prefix+d"
type = "plugin_action"
command = "ports.open"
```

Pick a key that is free in your keymap. `herdr --default-config` lists the built-in
bindings.

## Keys

| key | what |
| --- | --- |
| `↑` `↓` `j` `k`, wheel | move |
| `enter` or `o` | open the URL in your browser |
| `x` | kill, with a confirmation dialog |
| `s` | sort: port, then cpu, then memory |
| `/` | filter by port, project, user, or command |
| `u` | include UDP |
| `r` | reload now (it also refreshes every 4s) |
| `q` | close |

In the kill dialog: `enter` sends SIGTERM, `K` sends SIGKILL, `esc` cancels.

Sorting by cpu or memory collapses each process to a single row, so a process
holding three ports reads `17500 +2` and is one decision rather than three.

## What it reads

One `lsof -nP -iTCP -sTCP:LISTEN` for the ports, one `lsof -d cwd` and one `ps`
for the working directories, cpu, memory, and argv. Three processes per refresh,
no daemon, no state.

Ports running a known non-HTTP service (5432, 6379, 3306, 5037 and friends) show
no URL, because opening a browser at Postgres helps nobody.

## Limits

- `ps %cpu` on macOS is a decayed average over the process lifetime, not an
  instantaneous sample. A process that spiked a minute ago reads low.
- Killing a process owned by another user fails with a permission error. There is
  no sudo escalation.
- The row for Herdr itself is tagged `· self` and the dialog warns you before you
  kill your own multiplexer.

## Development

```bash
git clone https://github.com/ivorpad/herdr-ports
cd herdr-ports
./ports.py                 # run the TUI directly, no Herdr needed
./ports.py --demo mem      # print one static frame, sorted by memory
./ports.py --json          # machine-readable dump
herdr plugin link "$PWD"   # register it as a plugin from this directory
```

A linked plugin re-runs the file on every open, so edits need no re-link.

## herdrctl.py

Herdr's CLI refuses to run when its protocol is newer than the running server's,
which happens after you upgrade but before you restart. That blocks `plugin link`
and `plugin pane open` until every pane process dies. The server itself answers
fine, so this speaks to its socket directly:

```bash
./herdrctl.py plugin.list
./herdrctl.py plugin.link "{\"path\": \"$PWD\"}"
./herdrctl.py plugin.pane.open '{"plugin_id":"ports","entrypoint":"ports","focus":true}'
```

Useful for installing this plugin without restarting Herdr, and for anything else
you need from the socket API mid-session.

## License

MIT
