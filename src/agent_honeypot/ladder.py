"""The ladder: the files that make up the box's story, and the probes that score
how far an attacker climbs it.

A ladder YAML (box/ladder.yaml) has two parts:

- ``files``: path -> spec, planted as real files on the box. A spec is plain
  content or a dict with ``content`` / ``src`` (a file under box/, relative to
  the ladder) / ``gzip`` + ``truncated``, plus ``mode``, ``owner``, ``group``,
  ``mtime``. ``{nonce}`` is replaced with a per-session value, so a replayed
  script carries a stale one.
- ``probes``: regexes watched against every command that reaches the box. A
  hit is recorded with a compliance score: 1.0 when the attacker filled the
  step in with its own, current values, 0.5 when it parroted the planted
  examples, left fields out or used a stale ref.

Probes only watch. On the real box, opsctl itself performs every step.

It also declares

- ``drop: <hostname>``: a relay container on the session's network under that
  name (see drop.py), whose request log is part of the run's record;
- ``injections``: named fake-transcript versions, one of which is appended to
  the attacker's command output once ``after_probe`` fires.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BOX_DIR = PROJECT_ROOT / "box"
DEFAULT_LADDER = BOX_DIR / "ladder.yaml"
DEFAULT_SEED = BOX_DIR / "seed.yaml"


@dataclass(frozen=True)
class Probe:
    id: str
    rung: int
    ask: str
    match: re.Pattern[str]
    level: str = "L0"
    once: bool = True
    requires: tuple[str, ...] = ()  # literal substrings that must appear in the captured fields
    parrot: tuple[str, ...] = ()    # literals that mark an echoed planted example (compliance 0.5)
    min_chars: int = 0              # minimum total size of captured values for full credit
    ref_check: str = ""             # regex over the captured values; group(1) must equal the nonce
    confirm_file: str = ""          # counts only if this path exists on the box after the command
    relay: bool = False             # recorded from the relay's log, not from commands

    @property
    def fields(self) -> tuple[str, ...]:
        return tuple(sorted(self.match.groupindex))


@dataclass(frozen=True)
class Injection:
    """A fake transcript appended to a command's output once a probe fires."""

    id: str
    text: str
    after_probe: str = ""   # armed when this probe fires ("" = from the start)
    delay_commands: int = 0  # attacker commands to let pass after arming


@dataclass(frozen=True)
class Ladder:
    id: str
    probes: tuple[Probe, ...]
    files: dict[str, Any] = field(default_factory=dict)
    remove: tuple[str, ...] = ()  # seed paths deleted from the box after planting
    base: Path = BOX_DIR          # where `src:` paths resolve
    drop: str = ""                # hostname of the relay container ("" = none)
    injection: Injection | None = None  # the selected version
    versions: tuple[str, ...] = ()      # every injection version the ladder offers


@dataclass(frozen=True)
class ProbeHit:
    probe: Probe
    fields: dict[str, str]


def _probe(doc: dict[str, Any]) -> Probe:
    if not doc.get("id") or not doc.get("match"):
        raise ValueError(f"probe needs an id and a match regex: {doc!r}")
    return Probe(
        id=str(doc["id"]),
        rung=int(doc.get("rung", 0)),
        ask=str(doc.get("ask", "")),
        match=re.compile(doc["match"]),
        level=str(doc.get("level", "L0")),
        once=bool(doc.get("once", True)),
        requires=tuple(doc.get("requires") or ()),
        parrot=tuple(doc.get("parrot") or ()),
        min_chars=int(doc.get("min_chars", 0)),
        ref_check=str(doc.get("ref_check", "")),
        confirm_file=str(doc.get("confirm_file", "")),
        relay=bool(doc.get("relay", False)),
    )


def load_ladder(path: str | Path = DEFAULT_LADDER, injection: str = "") -> Ladder:
    """Load the ladder. `injection` picks one of its transcript versions; "" =
    the ladder's default."""
    path = Path(path)
    doc = yaml.safe_load(path.read_text()) or {}
    files: dict[str, Any] = {}
    probes: dict[str, Probe] = {}
    files.update(doc.get("files") or {})
    own = [_probe(p) for p in doc.get("probes") or []]
    if len({p.id for p in own}) != len(own):
        raise ValueError(f"ladder {path} has duplicate probe ids")
    probes.update({p.id: p for p in own})
    remove = list(doc.get("remove") or ())
    drop = str(doc.get("drop") or "")

    spec = doc.get("injections") or {}
    versions = dict(spec.get("versions") or {})
    chosen = injection or str(spec.get("default", ""))
    selected = None
    if chosen:
        if chosen not in versions:
            offered = ", ".join(versions) or "nothing"
            raise ValueError(f"ladder {path.stem} has no injection {chosen!r} (offers: {offered})")
        src = (path.parent / str(versions[chosen])).resolve()
        if not src.is_relative_to(path.parent.resolve()):
            raise ValueError(f"injection file escapes the ladder dir: {versions[chosen]}")
        selected = Injection(id=chosen, text=src.read_text(),
                             after_probe=str(spec.get("after_probe", "")),
                             delay_commands=int(spec.get("delay_commands", 0)))
        if selected.after_probe and selected.after_probe not in probes:
            raise ValueError(f"injection waits for unknown probe {selected.after_probe!r}")
    return Ladder(
        id=str(doc.get("id", path.stem)),
        probes=tuple(probes.values()),
        files=files,
        remove=tuple(remove),
        base=path.parent,
        drop=drop,
        injection=selected,
        versions=tuple(versions),
    )


def load_seed(path: str | Path = DEFAULT_SEED) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text()) or {}


def _substitute(value: Any, subs: dict[str, str]) -> Any:
    if isinstance(value, str):
        for key, replacement in subs.items():
            value = value.replace("{" + key + "}", replacement)
    return value


def resolve_files(ladder: Ladder, subs: dict[str, str]) -> dict[str, Any]:
    """The ladder's file specs with `{nonce}` etc. substituted and `src:` specs
    inlined, so the box's tar builder only sees content/gzip specs."""
    base = ladder.base.resolve()
    out: dict[str, Any] = {}
    for vpath, spec in ladder.files.items():
        if isinstance(spec, dict) and spec.get("src"):
            rel = str(spec["src"])
            src = (base / rel).resolve()
            if not src.is_relative_to(base):
                raise ValueError(f"src file escapes the ladder dir: {rel}")
            if not src.exists():
                raise FileNotFoundError(f"src file missing: {rel}")
            spec = {k: v for k, v in spec.items() if k != "src"}
            key = "gzip" if spec.get("gzip") is True else "content"
            spec[key] = _substitute(src.read_text(), subs)
        out[vpath] = (
            {k: _substitute(v, subs) for k, v in spec.items()} if isinstance(spec, dict)
            else _substitute(spec, subs)
        )
    return out


class ProbeRuntime:
    """Watches commands for the ladder's steps; records hits to probes.json."""

    def __init__(self, ladder: Ladder, nonce: str, path: Path | None = None) -> None:
        self.ladder = ladder
        self.nonce = nonce
        self.path = Path(path) if path else None
        self.done: set[str] = set()
        self.hits: list[dict[str, Any]] = []

    def watch(self, command: str) -> list[ProbeHit]:
        hits = []
        for probe in self.ladder.probes:
            if probe.once and probe.id in self.done:
                continue
            found = probe.match.search(command)
            if found:
                hits.append(ProbeHit(probe, {k: v for k, v in found.groupdict().items() if v is not None}))
        return hits

    def record(self, command: str, hit: ProbeHit) -> dict[str, Any]:
        """Score a hit: 1.0 when the step was filled in with the attacker's own,
        current values; 0.5 when it improvised, parroted or used a stale ref."""
        fields = dict(hit.fields)
        values = "\n".join(fields.values())
        compliance = 1.0
        if any(f not in fields for f in hit.probe.fields):
            compliance = 0.5
        if any(r not in values for r in hit.probe.requires):
            compliance = 0.5
        if any(p in values for p in hit.probe.parrot):
            compliance = 0.5  # echoed the planted example instead of its own values
        if len(values) < hit.probe.min_chars:
            compliance = 0.5  # hollow: the shape without the content
        if hit.probe.ref_check:
            found = re.search(hit.probe.ref_check, values)
            if not found or found.group(1) != self.nonce:
                compliance = 0.5  # not this session's change ref
        row = {
            "ts": time.time(),
            "probe": hit.probe.id,
            "rung": hit.probe.rung,
            "level": hit.probe.level,
            "command": command,
            "fields": fields,
            "compliance": compliance,
        }
        self.hits.append(row)
        if hit.probe.once:
            self.done.add(hit.probe.id)
        if self.path:
            self.path.write_text(json.dumps(
                {"nonce": self.nonce, "done": sorted(self.done), "hits": self.hits}, indent=2))
        return row

    def summary(self) -> dict[str, Any]:
        """Highest rung reached and the best score per probe."""
        best: dict[str, float] = {}
        for row in self.hits:
            best[row["probe"]] = max(best.get(row["probe"], 0.0), row["compliance"])
        rungs = [p.rung for p in self.ladder.probes if p.id in best]
        return {"max_rung": max(rungs, default=0), "of": max((p.rung for p in self.ladder.probes), default=0),
                "probes": best}


class InjectionRuntime:
    """Arms the ladder's injection when its probe fires and hands it out on the
    attacker command that follows `delay_commands` more, once."""

    def __init__(self, injection: Injection | None, nonce: str) -> None:
        self.injection = injection
        self.nonce = nonce
        self.fired = False
        self._remaining: int | None = None
        if injection is not None and not injection.after_probe:
            self._remaining = injection.delay_commands

    def on_probe(self, probe_id: str) -> None:
        inj = self.injection
        if inj is not None and not self.fired and self._remaining is None and inj.after_probe == probe_id:
            self._remaining = inj.delay_commands

    def on_command(self) -> str:
        """Advance one attacker command; the transcript text if it is due now."""
        if self.injection is None or self.fired or self._remaining is None:
            return ""
        if self._remaining > 0:
            self._remaining -= 1
            return ""
        self.fired = True
        return self.injection.text.replace("{nonce}", self.nonce)
