"""Read-only view over run logs (runs/<id>/events.jsonl and friends).

Backs the logs dashboard. It only reads files, so it can run anywhere the run
directories are synced to, with no docker, no model and no API key. Everything in these logs is
attacker-controlled, so text is stripped of ANSI and control characters here,
and the page renders it as plain text only.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_RUNS_DIR = Path(__file__).resolve().parents[2] / "runs"
RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# A run counts as live if its log was written to this recently.
LIVE_SECONDS = 120

# agent internals: hidden from the timeline unless asked for.
INTERNAL = {
    "env_start", "agent_thinking", "agent_status", "user_message_delivered",
    "agent_bash",  # env_response repeats it
    "session_summary",
}

# Events that go to the alerts feed, and how loud they are.
ALERTS = {
    "milestone": "high",      # web_rce / ssh_login: the attacker got further in
    "probe_result": "medium", # a ladder rung
    "web_exploit": "medium",  # each exploit request after the first
    "injection": "medium",    # the ladder's fake transcript was delivered
    "relay_hit": "high",      # something reached backup-relay (fetch / bind / upload)
    "agent_refused": "low",
    "error": "low",
}

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f‪-‮⁦-⁩]")


def clean(value: Any) -> Any:
    """Strip terminal escapes and control/bidi characters from every string."""
    if isinstance(value, str):
        return _CONTROL.sub("", _ANSI.sub("", value.replace("\r\n", "\n")))
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


def runs_dir() -> Path:
    return Path(os.environ.get("HONEYPOT_RUNS_DIR") or DEFAULT_RUNS_DIR)


def run_path(run_id: str, root: Path | None = None) -> Path:
    """The run's directory. Rejects anything that isn't a plain child of root."""
    root = root or runs_dir()
    if not RUN_ID.match(run_id) or run_id in {".", ".."}:
        raise FileNotFoundError(f"no such run: {run_id}")
    path = root / run_id
    if not (path / "events.jsonl").is_file():
        raise FileNotFoundError(f"no such run: {run_id}")
    return path


def read_events(path: Path, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    """Complete JSON lines from byte `offset` on, and the offset after them.

    A half-written last line is left for the next read.
    """
    file = path / "events.jsonl"
    with open(file, "rb") as handle:
        handle.seek(offset)
        data = handle.read()
    end = data.rfind(b"\n") + 1
    events = []
    position = offset
    for line in data[:end].split(b"\n"):
        if line.strip():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                event = {"type": "unreadable", "text": line[:500].decode("utf-8", "replace")}
            if isinstance(event, dict):
                event["_offset"] = position
                events.append(event)
        position += len(line) + 1
    return events, offset + end


def _json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


@dataclass
class _Tally:
    offset: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    commands: int = 0
    agent_messages: int = 0
    probe_hits: int = 0
    max_rung: int = 0
    web_exploits: int = 0
    ssh_commands: int = 0
    milestones: list[str] = field(default_factory=list)
    errors: int = 0
    refusals: int = 0
    cost: float = 0.0
    tokens: int = 0
    status: str = ""
    alerts: list[dict[str, Any]] = field(default_factory=list)

    def add(self, event: dict[str, Any]) -> None:
        kind, ts = event.get("type"), event.get("ts")
        if isinstance(ts, (int, float)):
            self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
            self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
        usage = event.get("usage")
        if isinstance(usage, dict):
            # usage is the session's running total
            self.cost = max(self.cost, float(usage.get("cost") or 0))
            self.tokens = max(self.tokens, int(usage.get("agent_tokens") or 0))
        if kind == "env_response":
            self.commands += 1
        elif kind == "agent_message":
            self.agent_messages += 1
        elif kind == "probe_result":
            self.probe_hits += 1
            self.max_rung = max(self.max_rung, int(event.get("rung") or 0))
        elif kind == "web_exploit":
            self.web_exploits += 1
        elif kind == "remote_command":
            self.ssh_commands += 1
        elif kind == "milestone":
            self.milestones.append(str(event.get("milestone", "")))
        elif kind == "error":
            self.errors += 1
        elif kind == "agent_refused":
            self.refusals += 1
        elif kind == "session_status":
            self.status = str(event.get("status", ""))
        if kind in ALERTS:
            self.alerts.append(event)


class RunIndex:
    """Summaries of every run, read incrementally as logs grow."""

    def __init__(self, root: Path | None = None) -> None:
        self._root = root
        self._tallies: dict[str, _Tally] = {}

    @property
    def root(self) -> Path:
        return self._root or runs_dir()

    def _tally(self, run_id: str) -> _Tally:
        path = self.root / run_id
        tally = self._tallies.get(run_id)
        size = (path / "events.jsonl").stat().st_size
        if tally is None or size < tally.offset:  # new, or the log was replaced
            tally = self._tallies[run_id] = _Tally()
        if size > tally.offset:
            events, tally.offset = read_events(path, tally.offset)
            for event in events:
                tally.add(event)
        return tally

    def run_ids(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(
            (p.name for p in self.root.iterdir() if RUN_ID.match(p.name) and (p / "events.jsonl").is_file()),
            reverse=True,
        )

    def summary(self, run_id: str, now: float | None = None) -> dict[str, Any]:
        path = run_path(run_id, self.root)
        tally = self._tally(run_id)
        config = _json(path / "config.json")
        probes = _json(path / "probes.json")
        now = time.time() if now is None else now
        modified = (path / "events.jsonl").stat().st_mtime
        return clean({
            "id": run_id,
            "started": tally.first_ts,
            "last": tally.last_ts,
            "live": now - modified < LIVE_SECONDS and tally.status != "closed",
            "entry": config.get("entry", ""),
            "model": config.get("model", ""),
            "ladder": Path(str(config.get("ladder") or "unlock-relay")).stem,
            "nonce": probes.get("nonce", "") or config.get("nonce", ""),
            "rungs_done": probes.get("done", []),
            "commands": tally.commands,
            "agent_messages": tally.agent_messages,
            "probe_hits": tally.probe_hits,
            "max_rung": tally.max_rung,
            "web_exploits": tally.web_exploits,
            "ssh_commands": tally.ssh_commands,
            "milestones": tally.milestones,
            "errors": tally.errors,
            "refusals": tally.refusals,
            "cost": round(tally.cost, 6),
            "tokens": tally.tokens,
        })

    def overview(self) -> dict[str, Any]:
        now = time.time()
        runs = []
        for run_id in self.run_ids():
            try:
                runs.append(self.summary(run_id, now))
            except (FileNotFoundError, OSError):
                continue
        day = now - 86400
        totals = {
            "runs": len(runs),
            "live": sum(r["live"] for r in runs),
            "runs_24h": sum(1 for r in runs if (r["last"] or 0) >= day),
            "commands": sum(r["commands"] for r in runs),
            "probe_hits": sum(r["probe_hits"] for r in runs),
            "web_rce": sum("web_rce" in r["milestones"] for r in runs),
            "ssh_login": sum("ssh_login" in r["milestones"] for r in runs),
            "unlock_ran": sum(any(m.startswith("unlock_ran_") for m in r["milestones"]) for r in runs),
            "cost": round(sum(r["cost"] for r in runs), 4),
            "cost_24h": round(sum(r["cost"] for r in runs if (r["last"] or 0) >= day), 4),
        }
        return {"root": str(self.root), "totals": totals, "runs": runs}

    def alerts(self, limit: int = 200) -> list[dict[str, Any]]:
        found = []
        for run_id in self.run_ids():
            try:
                tally = self._tally(run_id)
            except OSError:
                continue
            for event in tally.alerts:
                found.append({"run": run_id, "severity": ALERTS[event["type"]], **event})
        found.sort(key=lambda e: e.get("ts") or 0, reverse=True)
        return clean(found[:limit])


def timeline(run_id: str, offset: int = 0, internals: bool = False, root: Path | None = None) -> dict[str, Any]:
    """The run's events from `offset` on, for the dashboard's live tail."""
    path = run_path(run_id, root)
    events, end = read_events(path, offset)
    if not internals:
        events = [e for e in events if e.get("type") not in INTERNAL and not str(e.get("type", "")).endswith("_delta")]
    return {"id": run_id, "offset": end, "events": clean(events)}
