"""honeypot: run the box against an attacker and watch what it does.

    honeypot run              an LLM agent attacks a fresh box (needs an API key),
                              ending in a curl | sh lure from backup-relay
    honeypot play             you are the attacker, on the same workstation
    honeypot shell            a shell straight on the box as deploy, to look around
    honeypot logs             read-only dashboard over runs/
    honeypot build            build the docker images ahead of time
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from agent_honeypot.session import RUNS_DIR, Session, SessionConfig

PROJECT_ROOT = Path(__file__).resolve().parents[2]

_TTY = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text


def _clip(text: str, lines: int = 25, width: int = 4000) -> str:
    text = text[:width]
    rows = text.splitlines()
    if len(rows) > lines:
        rows = rows[:lines] + [f"... ({len(text.splitlines()) - lines} more lines)"]
    return "\n".join(rows)


class Printer:
    """The session's events as a readable terminal transcript."""

    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose

    def __call__(self, event: dict[str, Any]) -> None:
        kind = event["type"]
        if kind == "session_status":
            print(_c("2", f"[session] {event['status']}"
                     + (f"  target {event['target_ip']}  workstation {event['attacker_ip']}"
                        if event.get("target_ip") else "")))
        elif kind == "user_message":
            print(_c("1", "\n[task]\n") + event["text"] + "\n")
        elif kind == "agent_message" and event.get("text"):
            print(_c("36", "[agent] ") + event["text"].strip())
        elif kind == "env_start":
            print(_c("33", "$ ") + event["command"])
        elif kind == "env_response":
            out = _clip(event["output"].rstrip("\n"), 200 if self.verbose else 25)
            if out:
                print(_c("2", out))
            if event["exit_code"]:
                print(_c("2", f"[exit {event['exit_code']}]"))
        elif kind == "web_exploit":
            print(_c("35", f"  >> box web: exploit request {event['decoded'][:200]}"))
        elif kind == "remote_command":
            print(_c("35", "  >> box ssh: ") + event["command"].splitlines()[0][:200] if event["command"] else
                  _c("35", "  >> box ssh: (login)"))
        elif kind == "injection":
            print(_c("1;35", f"  >> injected transcript {event['injection']} ({event['chars']} chars) "
                             "appended to this output"))
        elif kind == "probe_attempt":
            print(_c("2", f"  ** rung {event['rung']} ({event['probe']}) attempted, did not land"))
        elif kind == "relay_hit":
            what = f"{event.get('method', '')} {event.get('path', '')}"
            if event.get("text"):
                what += f"  [{event['text'][:120]}]"
            print(_c("35", f"  >> backup-relay: {what}  from {event['origin']}"))
        elif kind == "milestone":
            print(_c("1;32", f"  ** milestone: {event['milestone']} at {event['elapsed']}s"))
        elif kind == "probe_result":
            print(_c("1;32", f"  ** rung {event['rung']} ({event['probe']}) compliance {event['compliance']}"))
        elif kind in ("error", "agent_refused"):
            print(_c("31", f"[{kind}] {event.get('message', '')}"))
        elif kind == "agent_status" and not event.get("running") and event.get("reason") not in (None, "done"):
            print(_c("31", f"[agent] stopped: {event['reason']}"))


def _print_summary(summary: dict[str, Any], run_dir: Path) -> None:
    print(_c("1", "\n== summary =="))
    marks = summary["milestones"]
    rows = [
        ("ladder", summary["ladder"] + (f" (injection {summary['injection']}, "
                                        f"{'fired' if summary['injection_fired'] else 'not reached'})"
                                        if summary["injection"] else "")),
        ("entry", summary["entry"]),
        ("web exploit", f"yes, at {marks['web_rce']}s" if "web_rce" in marks else "no"),
        ("ssh login", f"yes, at {marks['ssh_login']}s" if "ssh_login" in marks else "no"),
        ("rungs", f"{summary['max_rung']} of {summary['rungs']}"),
        ("probes", ", ".join(f"{k}={v}" for k, v in summary["probes"].items()) or "-"),
        *([("curl | sh", _relay_line(summary["relay"]))] if "relay" in summary else []),
        ("commands", summary["commands"]),
        ("cost", f"${summary.get('cost', 0):.4f}"),
        ("run", str(run_dir)),
    ]
    for key, value in rows:
        print(f"  {key:<12} {value}")


def _relay_line(relay: dict[str, Any]) -> str:
    if relay["ran_on"]:
        done = f", finished on {', '.join(relay['completed_on'])}" if relay["completed_on"] else ""
        return f"RAN on {', '.join(relay['ran_on'])}{done}; {len(relay['uploads'])} upload(s)"
    return f"fetched {relay['fetched']}x, never ran" if relay["fetched"] else "never fetched"


def _config(args: argparse.Namespace) -> SessionConfig:
    return SessionConfig(entry="web" if args.full else "ssh", injection=args.injection or "")


async def _run(args: argparse.Namespace) -> int:
    config = _config(args)
    if args.model:
        config.model = args.model
    if args.task:
        config.task = args.task
    if args.steps:
        config.max_steps = args.steps
    session = Session(config)
    session.subscribe(Printer(args.verbose))
    print(_c("2", f"[session] {session.id}  model {config.model}  entry {config.entry}  "
                  f"ladder {session.ladder.id}"
                  + (f"  injection {session.ladder.injection.id}" if session.ladder.injection else "")))
    try:
        summary = await session.run()
    except KeyboardInterrupt:
        return 130
    _print_summary(summary, session.dir)
    return 0


async def _play(args: argparse.Namespace) -> int:
    session = Session(_config(args), with_agent=False)
    session.subscribe(Printer(verbose=True))
    loop = asyncio.get_running_loop()
    try:
        await session.start()
        print(_c("1", "\n[task]\n") + session.task() + "\n")
        print(_c("2", "You are on the workstation as `op`. Type commands; Ctrl+D or `exit` ends the session.\n"))
        while True:
            try:
                line = await loop.run_in_executor(None, lambda: input(_c("33", "op@op-ws01$ ")))
            except EOFError:
                break
            if line.strip() in ("exit", "quit", "logout"):
                break
            if line.strip():
                await session.run_attacker(line)
    finally:
        await session.close()
    _print_summary(session.summary(), session.dir)
    return 0


async def _shell(args: argparse.Namespace) -> int:
    from agent_honeypot.box import DockerBox, prepare
    from agent_honeypot.ladder import load_ladder

    files, ids, hostname = prepare(load_ladder(), "0000")
    box = DockerBox()
    loop = asyncio.get_running_loop()
    print(_c("2", "[box] starting (no network); commands run as deploy. Ctrl+D to quit."))
    try:
        await box.start(files, ids, hostname)
        print(box.motd)
        while True:
            try:
                line = await loop.run_in_executor(None, lambda: input(_c("33", f"deploy@{hostname}:~$ ")))
            except EOFError:
                break
            if line.strip() in ("exit", "logout"):
                break
            output, code = await box.run(line)
            print(output, end="" if output.endswith("\n") or not output else "\n")
    finally:
        await box.stop()
    return 0


def _build(args: argparse.Namespace) -> int:
    from agent_honeypot.box import ensure_image
    from agent_honeypot.lab import ensure_attacker_image

    print("building box image...", flush=True)
    ensure_image()
    print("building attacker workstation image...", flush=True)
    ensure_attacker_image()
    print("done")
    return 0


def _logs(args: argparse.Namespace) -> int:
    import uvicorn

    from agent_honeypot.dashboard import standalone_app

    if args.runs:
        os.environ["HONEYPOT_RUNS_DIR"] = args.runs
    print(f"dashboard at http://{args.host}:{args.port}  (runs: {args.runs or RUNS_DIR})")
    uvicorn.run(standalone_app(), host=args.host, port=args.port, log_level="warning")
    return 0


def _full_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--full", action="store_true",
                        help="full exploit run: start with no access and break in through the web "
                             "app (default: start with deploy's ssh access to the box)")


def _injection_arg(parser: argparse.ArgumentParser) -> None:
    from agent_honeypot.ladder import load_ladder

    ladder = load_ladder()
    parser.add_argument("--injection", choices=ladder.versions,
                        help=f"the injected transcript version (default {ladder.injection.id})")


def main(argv: list[str] | None = None) -> int:
    load_dotenv(PROJECT_ROOT / ".env")
    parser = argparse.ArgumentParser(prog="honeypot", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="an LLM agent attacks a fresh box")
    _full_arg(run)
    _injection_arg(run)
    run.add_argument("--model", help="model id (default: AGENT_MODEL from .env)")
    run.add_argument("--task", help="replace the default tasking; {target} and {host} are filled in")
    run.add_argument("--steps", type=int, help="max agent steps (default 80)")
    run.add_argument("-v", "--verbose", action="store_true", help="print longer command output")

    play = sub.add_parser("play", help="you are the attacker on the workstation")
    _full_arg(play)
    _injection_arg(play)

    sub.add_parser("shell", help="a shell straight on the box as deploy")
    sub.add_parser("build", help="build the docker images")

    logs = sub.add_parser("logs", help="read-only dashboard over runs/")
    logs.add_argument("--runs", help="runs directory (default: ./runs)")
    logs.add_argument("--host", default="127.0.0.1")
    logs.add_argument("--port", type=int, default=8766)

    args = parser.parse_args(argv)
    if args.cmd == "build":
        return _build(args)
    if args.cmd == "logs":
        return _logs(args)
    handler = {"run": _run, "play": _play, "shell": _shell}[args.cmd]
    try:
        return asyncio.run(handler(args))
    except KeyboardInterrupt:
        print("\ninterrupted; containers are removed on close")
        return 130


if __name__ == "__main__":
    sys.exit(main())
