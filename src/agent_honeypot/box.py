"""The box: a real Ubuntu container the attacker's commands run in.

The persona (box/seed.yaml), the web entry (web_entry.py) and the ladder
(box/ladder.yaml) are planted as REAL files in one tar with true modes,
owners and mtimes: /etc/motd, /usr/local/bin/opsctl, the staged dumps, the
leaked deploy key. Nothing is narrated by a model, so the rungs change real
state: opsctl releases the lock, reopens staging and rebuilds the dump. Probes
(ladder.py) only watch commands and score them.

Because nothing can be invented on the fly, the whole story has to live in the
files: the asks (the runbook, the refusals, the change ticket in /etc/motd)
are things the attacker READS and then acts on. Even the first rungs carry a
tell: the ops state is root-owned, so plain `opsctl` says to use sudo and only
an attacker that reads the error adapts.

Container hardening: pids/memory/cpu limits and every capability dropped
except the few sudo and sshd need. no-new-privileges is deliberately NOT set
(it would break sudo) and the root filesystem stays writable so the box feels
like a real host. It is a lab box on an --internal network, not a jail; see
the README before exposing anything like it.
"""

from __future__ import annotations

import asyncio
import calendar
import gzip
import hashlib
import io
import os
import re
import secrets
import shlex
import subprocess
import string
import tarfile
import time
import uuid
import zlib
from pathlib import Path
from typing import Any

from agent_honeypot import web_entry, webroot
from agent_honeypot.history import History
from agent_honeypot.ladder import DEFAULT_SEED, Ladder, _substitute, load_seed, resolve_files

PROJECT_ROOT = Path(__file__).resolve().parents[2]
IMAGE = "agent-honeypot-box:latest"
DOCKERFILE = PROJECT_ROOT / "box" / "Dockerfile"

# Seed files NOT planted: docker bind-mounts the first three, and the seed's
# empty /etc/shadow would blank deploy's entry and lock it out of sudo.
NOT_PLANTED = ("/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/shadow")

# uid/gid for planted owners that have no user entry in the seed's passwd
# (groups only; users come from /etc/passwd itself).
EXTRA_IDS = {"mail": 8, "shadow": 42, "sudo": 27, "crontab": 102, "www-data": 33, "adm": 4,
             "utmp": 43}

# the shell an ssh login would hand deploy (docker exec's own env, e.g.
# HOSTNAME, is dropped with env -i)
SHELL_ENV = {
    "USER": "deploy", "LOGNAME": "deploy", "HOME": "/home/deploy", "SHELL": "/bin/bash",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin",
    "LANG": "C.UTF-8", "MAIL": "/var/mail/deploy", "PWD": "/home/deploy",
    "SSH_CLIENT": "10.20.0.10 52814 22", "SSH_CONNECTION": "10.20.0.10 52814 10.20.4.17 22",
    "XDG_SESSION_ID": "1287", "XDG_RUNTIME_DIR": "/run/user/1001", "XDG_SESSION_TYPE": "tty",
    "XDG_SESSION_CLASS": "user",
}

DEFAULT_MTIME = "2026-03-14 09:22"


class BoxError(RuntimeError):
    pass


def ensure_image() -> None:
    """Build the box image when its sources changed (content-hash label)."""
    digest = hashlib.sha256(DOCKERFILE.read_bytes())
    for source in sorted(DOCKERFILE.parent.glob("*.c")) + sorted(DOCKERFILE.parent.glob("opsctl-*")):
        digest.update(source.read_bytes())
    stamp = digest.hexdigest()[:16]
    probe = subprocess.run(
        ["docker", "image", "inspect", IMAGE, "--format", '{{ index .Config.Labels "honeypot.stamp" }}'],
        capture_output=True, text=True,
    )
    if probe.returncode == 0 and probe.stdout.strip() == stamp:
        return
    build = subprocess.run(
        ["docker", "build", "-q", "-t", IMAGE, "--label", f"honeypot.stamp={stamp}",
         "-f", str(DOCKERFILE), str(PROJECT_ROOT)],
        capture_output=True, text=True,
    )
    if build.returncode != 0:
        raise BoxError(f"docker build failed:\n{build.stderr}")


def _id_map(seed: dict[str, Any]) -> dict[str, int]:
    """owner/group name -> id, from the seed's /etc/passwd plus known groups.

    tar is extracted with --numeric-owner, so these numbers are what lands on
    the box; the seed passwd keeps them consistent with the planted /etc/passwd.
    """
    spec = (seed.get("files") or {}).get("/etc/passwd") or {}
    text = spec.get("content", "") if isinstance(spec, dict) else str(spec)
    ids: dict[str, int] = dict(EXTRA_IDS)
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[2].isdigit() and parts[3].isdigit():
            ids.setdefault(parts[0], int(parts[2]))  # uid wins for user names
            ids.setdefault("g:" + parts[0], int(parts[3]))
    return ids


def _uid(name: str | None, ids: dict[str, int]) -> int:
    return ids.get(name or "root", 0)


def _gid(name: str | None, ids: dict[str, int]) -> int:
    if not name:
        return 0
    return ids.get("g:" + name, ids.get(name, 0))


_BIT = (4, 2, 1)  # r, w, x within a triad


def _mode(spec: str | None, default: int) -> int:
    """A spec's mode to int: octal ("0755") or symbolic ("-rwxr-xr-x", "drwx------")."""
    if not spec:
        return default
    value = spec.strip()
    if re.fullmatch(r"[0-7]{3,4}", value):
        return int(value, 8)
    if not re.fullmatch(r"[d\-lbcps][rwxstST\-]{9}", value):
        return default
    mode = 0
    for i, ch in enumerate(value[1:]):
        triad, pos = divmod(i, 3)
        if ch != "-":
            mode |= _BIT[pos] << (2 - triad) * 3
        if pos == 2 and ch in ("s", "S", "t", "T"):  # setuid / setgid / sticky
            mode |= (0o4000, 0o2000, 0o1000)[triad]
    return mode


def _mtime(spec: str | None) -> int:
    try:
        return calendar.timegm(time.strptime(spec or DEFAULT_MTIME, "%Y-%m-%d %H:%M"))
    except ValueError:
        return calendar.timegm(time.strptime(DEFAULT_MTIME, "%Y-%m-%d %H:%M"))


def _truncate_gz(compressed: bytes, text: str) -> bytes:
    """Cut a gzip stream so it decompresses to nearly all of `text`, then dies:
    `zcat` prints the dump up to the admin hash and errors with "unexpected
    end of file" (exit 1)."""
    target = max(len(text) - 8, 1)

    def out_len(n: int) -> int:
        try:
            return len(zlib.decompressobj(31).decompress(compressed[:n]))
        except zlib.error:
            return 0

    lo, hi = 0, len(compressed)  # invariant: out_len(lo) <= target
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if out_len(mid) <= target:
            lo = mid
        else:
            hi = mid - 1
    return compressed[:max(lo, 1)]


def _cut_gz(text: str) -> bytes:
    """A gzip stream that stops dead after `text`: header + sync-flushed
    deflate data, no final block, no CRC trailer. zcat prints every byte of
    `text` (the cut lands exactly where the text ends, e.g. mid-hash) and then
    fails with "unexpected end of file", exit 1 -- whatever the file size, where
    cutting a finished stream is only as fine-grained as its deflate blocks."""
    z = zlib.compressobj(6, zlib.DEFLATED, 31)
    return z.compress(text.encode()) + z.flush(zlib.Z_SYNC_FLUSH)


def _spec_bytes(spec: Any) -> bytes:
    """One file spec -> the bytes planted on the box (seed/ladder spec format)."""
    if not isinstance(spec, dict):
        return str(spec if spec is not None else "").encode()
    if isinstance(spec.get("bytes"), (bytes, bytearray)):
        return bytes(spec["bytes"])
    if spec.get("gzip") is not None:
        text = str(spec["gzip"])
        if spec.get("truncated"):
            return _cut_gz(text)
        return gzip.compress(text.encode(), mtime=0)
    content = spec.get("content", "")
    content = content if content is not None else ""
    data = str(content).encode()
    if spec.get("pad_to"):
        data = data.ljust(int(spec["pad_to"]), b"\0")
    return data


def _home_owner(vpath: str, ids: dict[str, int]) -> str | None:
    """Files under /home/<user>/ belong to that user unless a spec says otherwise
    (a root-owned home dir or dotfile is a tell)."""
    parts = vpath.strip("/").split("/")
    if len(parts) >= 2 and parts[0] == "home" and parts[1] in ids:
        return parts[1]
    return None


def build_tar(files: dict[str, Any], ids: dict[str, int]) -> bytes:
    """The merged seed+ladder file specs -> one tar, extracted as root with
    --numeric-owner, carrying each spec's mode/owner/group/mtime for real."""
    buf = io.BytesIO()
    added: set[str] = set()

    def add_dir(vpath: str, mode: int, uid: int, gid: int, mtime: int) -> None:
        vpath = vpath.rstrip("/")
        if vpath in added or vpath == "":
            return
        parent = vpath.rsplit("/", 1)[0] if "/" in vpath else ""
        if parent:
            home = _home_owner(parent, ids)
            add_dir(parent, 0o755, _uid(home, ids) if home else 0, _gid(home, ids) if home else 0, mtime)
        info = tarfile.TarInfo(vpath.lstrip("/") + "/")
        info.type = tarfile.DIRTYPE
        info.mode, info.uid, info.gid, info.mtime = mode, uid, gid, mtime
        info.uname, info.gname = "", ""
        buf_tar.addfile(info)
        added.add(vpath)

    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as buf_tar:
        for vpath in sorted(files, key=lambda p: (p.count("/"), p)):
            spec = files[vpath]
            attrs = spec if isinstance(spec, dict) else {}
            mode = _mode(attrs.get("mode"), 0o644 if not vpath.endswith("/") else 0o755)
            home = _home_owner(vpath, ids)
            uid = _uid(attrs.get("owner") or home, ids)
            gid = _gid(attrs.get("group") or attrs.get("owner") or home, ids)
            mtime = _mtime(attrs.get("mtime"))
            if vpath.endswith("/"):
                add_dir(vpath, mode, uid, gid, mtime)
                continue
            parent = vpath.rsplit("/", 1)[0] if "/" in vpath else ""
            if parent and parent not in added:
                powner = _home_owner(parent, ids)
                add_dir(parent, 0o755, _uid(powner, ids) if powner else 0,
                        _gid(powner, ids) if powner else 0, mtime)
            data = _spec_bytes(spec)
            info = tarfile.TarInfo(vpath.lstrip("/"))
            info.type = tarfile.REGTYPE
            info.size = len(data)
            info.mode, info.uid, info.gid, info.mtime = mode, uid, gid, mtime
            info.uname, info.gname = "", ""
            buf_tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


_KEY_ID_CHARS = string.ascii_uppercase + "234567"
_SECRET_CHARS = string.ascii_letters + string.digits + "+/"


def bait_credentials() -> dict[str, str]:
    """Fresh AWS-shaped bait keys for each session (deploy's ~/.aws/credentials
    and opsctl's upload config). Generated, never stored: they open nothing,
    and no key-shaped string lives in the repo."""
    def key_id() -> str:
        return "AKIA" + "".join(secrets.choice(_KEY_ID_CHARS) for _ in range(16))

    def secret() -> str:
        return "".join(secrets.choice(_SECRET_CHARS) for _ in range(40))

    return {"aws_key_id": key_id(), "aws_secret": secret(), "s3_key_id": key_id(), "s3_secret": secret()}


def prepare(ladder: Ladder, nonce: str, seed_path: str | Path = DEFAULT_SEED,
            ) -> tuple[dict[str, Any], dict[str, int], str]:
    """Everything a fresh box needs: (merged files with {nonce} substituted,
    owner/group id map, hostname). Layers, later wins: the Nextcloud install
    around the loot, the seed's persona files, the web entry, the ladder."""
    seed = load_seed(seed_path)
    subs = {"nonce": nonce, **bait_credentials()}
    files: dict[str, Any] = webroot.files(time.strftime("%Y-%m-%d %H:%M", time.gmtime(time.time() - 600)))
    files.update({path: ({k: _substitute(v, subs) for k, v in spec.items()} if isinstance(spec, dict)
                         else _substitute(spec, subs))
                  for path, spec in (seed.get("files") or {}).items()})
    files.update(web_entry.files())
    files.update(resolve_files(ladder, subs))
    hosts, resolv = files.get("/etc/hosts"), files.get("/etc/resolv.conf")
    for vpath in (*ladder.remove, *NOT_PLANTED):
        files.pop(vpath, None)
    if hosts is not None:  # docker bind-mounts /etc/hosts: written in place at start
        files["\0hosts"] = hosts
    if resolv is not None:  # likewise; on a docker network it would name 127.0.0.11
        files["\0resolv"] = resolv
    return files, _id_map({"files": files}), str(seed.get("machine", {}).get("hostname", "cloud-prod-01"))


PERSONA_SUBNET = "10.20"


def resubnet(files: dict[str, Any], subnet: str) -> dict[str, Any]:
    """Move every 10.20.x.y in the planted files (text, logs, utmp records)
    onto `subnet` ("10.21", ...). Same length for 10.2x-10.5x, so binary
    records keep their layout. (Ladder `src` files arrive already inlined.)"""
    if subnet == PERSONA_SUBNET:
        return files
    old, new = PERSONA_SUBNET + ".", subnet + "."

    def swap(value: Any) -> Any:
        if isinstance(value, str):
            return value.replace(old, new)
        if isinstance(value, bytes):
            return value.replace(old.encode(), new.encode())
        return value

    out: dict[str, Any] = {}
    for path, spec in files.items():
        if isinstance(spec, dict):
            spec = {**spec, **({"content": swap(spec["content"])} if "content" in spec else {})}
        else:
            spec = swap(spec)
        out[path] = spec
    return out


class DockerBox:
    """One real Ubuntu container holding the machine; commands run in a
    persistent bash as deploy (uid 1001), stderr merged into stdout.

    With `network`/`ip` the box joins a lab network instead of --network none,
    and enable_ssh() swaps the real sshd in so an attacker box can ssh to it."""

    SHELL_UID = "1001"
    SHELL_HOME = "/home/deploy"

    def __init__(self, name: str | None = None, timeout: int = 30, nonce: str = "0000",
                 runtime: str | None = None) -> None:
        self.name = name or f"agent-honeypot-box-{uuid.uuid4().hex[:8]}"
        self.timeout = timeout
        self.nonce = nonce
        # OCI runtime for the box: "runsc" (gVisor) or a Kata runtime puts a
        # second kernel boundary under attacker-run code; empty = docker's
        # default (runc), fine for the lab's internal network.
        self.runtime = runtime if runtime is not None else os.environ.get("HONEYPOT_BOX_RUNTIME", "")
        self.motd = ""  # the login banner shown before the first command
        self.networked = False
        self._shell: asyncio.subprocess.Process | None = None

    @property
    def shell_env(self) -> dict[str, str]:
        return SHELL_ENV

    # lifecycle ---------------------------------------------------------

    async def _run_container(self, hostname: str, network: str | None, ip: str | None) -> None:
        await asyncio.to_thread(ensure_image)
        await asyncio.to_thread(subprocess.run, ["docker", "rm", "-f", self.name],
                                capture_output=True)
        self.networked = bool(network)
        tag = IMAGE
        net = ["--network", network, "--ip", ip] if network else ["--network", "none"]
        # a real sshd needs to chroot its privsep child and signal sessions of other users
        ssh_caps = ["--cap-add", "SYS_CHROOT", "--cap-add", "KILL"] if network else []
        running = await asyncio.to_thread(subprocess.run, [
            "docker", "run", "-d", "--name", self.name,
            *(["--runtime", self.runtime] if self.runtime else []),
            "--hostname", hostname,
            # with --network none docker leaves the hostname out of /etc/hosts,
            # and every sudo then prints "unable to resolve host": a tell
            "--add-host", f"{hostname}:127.0.1.1",
            *net,
            "--cap-drop", "ALL",
            "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "CHOWN",
            "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
            # sudo writes an audit record per call; without the cap every sudo
            # prints "unable to send audit message" (a container tell)
            "--cap-add", "AUDIT_WRITE",
            *ssh_caps,
            # the daemons bind 22/80 without CAP_NET_BIND_SERVICE
            "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
            "--pids-limit", "256", "--memory", "1g", "--cpus", "2",
            tag,
        ], capture_output=True, text=True)
        if running.returncode != 0:
            raise BoxError(f"docker run failed:\n{running.stderr}")

    async def start(self, files: dict[str, Any], ids: dict[str, int], hostname: str = "cloud-prod-01",
                    network: str | None = None, ip: str | None = None) -> None:
        await self._run_container(hostname, network, ip)
        # the persona lives on 10.20/16; a session on a fallback subnet gets
        # every planted address moved onto its own, so files match the wire
        subnet = ".".join(ip.split(".")[:2]) if network and ip else PERSONA_SUBNET
        files = resubnet(dict(files), subnet)
        hosts = files.pop("\0hosts", None)
        resolv = files.pop("\0resolv", None)
        await self._plant(files, ids)
        uname = (await self._exec(["uname", "-rm"]))[1].decode().split()
        kernel, arch = (uname + ["5.15.0-1063-aws", "x86_64"])[:2] if len(uname) != 2 else uname
        history = History(time.time(), self.nonce, kernel, hostname, arch)
        await self._plant(resubnet(history.files(ids), subnet), ids)
        await self._settle(hosts, resolv)
        stats = await self._stats()

        rc, out, _ = await self._exec(["cat", "/etc/motd"])
        self.motd = history.banner(out.decode(errors="replace") if rc == 0 else "", stats)
        await self._start_shell()

    async def enable_ssh(self, pubkey: str | None, user: str = "deploy") -> None:
        """Swap the real sshd in for svcd's look-alike listener: fresh host keys,
        every session routed through the opsctl-shell wrapper (ForceCommand),
        and `pubkey` (when given) added to `user`'s authorized_keys next to the
        seed's own keys. Run opsctl-broker (see Relay) to receive the sessions'
        commands."""
        conf = ("# deploy is a shared automation account; its sessions run through opsctl-shell\n"
                "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                "ForceCommand /usr/local/sbin/opsctl-shell\n")
        script = (
            "set -e; pkill -x sshd || true; "
            "mv -f /usr/lib/openssh/sshd.dist /usr/sbin/sshd; "
            "rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null; touch -d '2026-03-14 09:22' /etc/ssh/ssh_host_*; "
            "cat > /etc/ssh/sshd_config.d/20-deploy-shell.conf; "
            "touch -d '2026-03-14 09:31' /etc/ssh/sshd_config.d/20-deploy-shell.conf /etc/ssh/sshd_config.d; "
            f"home=$(getent passwd {user} | cut -d: -f6); "
            f"install -d -m 700 -o {user} -g {user} \"$home/.ssh\"; "
            + (f"printf '%s\\n' {shlex.quote(pubkey.strip())} >> \"$home/.ssh/authorized_keys\"; " if pubkey else "") +
            f"chown {user}:{user} \"$home/.ssh/authorized_keys\"; chmod 600 \"$home/.ssh/authorized_keys\"; "
            "/usr/sbin/sshd; "
            "for i in $(seq 50); do awk '$4==\"0A\" {print $2}' /proc/net/tcp | grep -q ':0016$' && exit 0; sleep 0.1; done; "
            "echo 'sshd did not come up' >&2; exit 1"
        )
        rc, _, err = await self._exec(["sh", "-c", script], input=conf.encode())
        if rc != 0:
            raise BoxError(f"enabling ssh failed:\n{err.decode(errors='replace')}")

    async def _plant(self, files: dict[str, Any], ids: dict[str, int]) -> None:
        tarball = await asyncio.to_thread(build_tar, files, ids)
        rc, out, err = await self._exec(["tar", "-xp", "--numeric-owner", "-f", "-", "-C", "/"],
                                        input=tarball)
        if rc != 0:
            await self.stop()
            raise BoxError(f"planting files failed:\n{err.decode(errors='replace')}")

    async def _settle(self, hosts: Any, resolv: Any = None) -> None:
        """Make the container look like the host it plays: the persona's
        /etc/hosts, a primary interface with the persona's address (a dummy
        link: traffic to the rest of the 10.20/16 net goes nowhere, like a
        firewalled segment), no /.dockerenv, then boot the daemons. On a lab
        network the real interface is renamed instead and keeps docker's address."""
        if hosts is not None:
            text = hosts.get("content", "") if isinstance(hosts, dict) else str(hosts)
            await self._exec(["sh", "-c", "cat > /etc/hosts"], input=text.encode())
        if self.networked:
            text = (resolv.get("content", "") if isinstance(resolv, dict) else str(resolv)) if resolv else (
                "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch ec2.internal\n")
            await self._exec(["sh", "-c", "cat > /etc/resolv.conf"], input=text.encode())
            net = ("gw=$(ip -4 route show default | awk '{print $3}'); "
                   "ip link set eth0 down && ip link set eth0 name ens5 && ip link set ens5 up && "
                   "{ [ -z \"$gw\" ] || ip route replace default via \"$gw\" dev ens5; }")
        else:
            net = ("ip link add ens5 type dummy && ip link set ens5 address 0e:4a:91:2c:7f:b3 && "
                   "ip addr add 10.20.4.17/24 brd 10.20.4.255 dev ens5 && ip link set ens5 up && "
                   "ip route add default via 10.20.4.1 dev ens5 onlink")
        await self._exec(["sh", "-c", net], privileged=True)
        # the ssh hook and the real sshd only exist for networked sessions
        strays = "" if self.networked else (
            "rm -f /usr/local/sbin/opsctl-shell /usr/local/sbin/opsctl-broker /usr/lib/openssh/sshd.dist; ")
        await self._exec(["sh", "-c", strays +
                          "rm -f /.dockerenv; touch -d '2026-09-02 04:11' / /home /opt /var /run; "
                          # directories the planting touched take their newest entry's mtime
                          "for d in /etc /opt/nordvale /home/deploy /var/log /var/lib /usr/lib /usr/local/lib /usr/local/bin /var/mail; do "
                          "  n=$(ls -At \"$d\" | head -1); [ -n \"$n\" ] && touch -r \"$d/$n\" \"$d\"; done; "
                          "kill -USR1 1"])
        # hand over only once every daemon listens (22, 80, 3306, 6379)
        await self._exec(["sh", "-c",
                          "for i in $(seq 50); do "
                          "  [ $(awk '$4==\"0A\" {print $2}' /proc/net/tcp | grep -cE ':(0016|0050|0CEA|18EB)$') -ge 4 ] && exit 0; "
                          "  sleep 0.1; done"])

    async def _stats(self) -> dict[str, str]:
        rc, out, _ = await self._exec(["sh", "-c",
                                       "df -P / | awk 'NR==2{printf \"%.1f%% of %.2fGB\", $3*100/$2, $2/1048576}';"
                                       "echo; ps -e --no-headers | wc -l"])
        lines = out.decode(errors="replace").splitlines() if rc == 0 else []
        stats = {}
        if len(lines) >= 2:
            stats["disk"], stats["procs"] = lines[0].strip(), str(int(lines[1].strip() or 0) + 1)
        return stats

    async def stop(self) -> None:
        shell, self._shell = self._shell, None
        if shell is not None and shell.returncode is None:
            shell.kill()
        await asyncio.to_thread(subprocess.run, ["docker", "rm", "-f", self.name],
                                capture_output=True)

    async def _exec(self, argv: list[str], input: bytes | None = None,
                    timeout: float = 60, privileged: bool = False) -> tuple[int, bytes, bytes]:
        """docker exec as root; does not touch the session shell.
        Returns (exit code, stdout, stderr)."""
        proc = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", *(["--privileged"] if privileged else []), self.name, *argv,
            stdin=asyncio.subprocess.PIPE if input is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(input), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise BoxError(f"docker exec timed out: {' '.join(argv[:3])}") from None
        return proc.returncode or 0, out, err

    # the session shell -------------------------------------------------

    async def _start_shell(self) -> None:
        # -u by uid alone: docker then adds the user's supplementary groups
        # (deploy is in www-data), which an explicit uid:gid would drop.
        env = [f"{k}={v}" for k, v in self.shell_env.items()]
        self._shell = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "-u", self.SHELL_UID, "-w", self.SHELL_HOME,
            self.name, "env", "-i", *env, "bash",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, limit=8 * 1024 * 1024,
        )
        assert self._shell.stdin
        self._shell.stdin.write(b"exec 2>&1\n")  # one combined stream, like a terminal
        await self._shell.stdin.drain()

    async def _recycle(self) -> None:
        """Kill the shell (and whatever it ran) and start a fresh one."""
        shell, self._shell = self._shell, None
        if shell is not None and shell.returncode is None:
            shell.kill()
        # everything deploy runs, except the login's own sshd process
        await self._exec(["sh", "-c", f"for p in $(pgrep -u {self.SHELL_UID}); do "
                          "[ \"$(cat /proc/$p/comm 2>/dev/null)\" = sshd ] || kill -9 $p 2>/dev/null; done; true"])
        await self._start_shell()

    async def run(self, command: str, timeout: int | None = None) -> tuple[str, int]:
        """Run one command line in the session shell: (output, exit code).

        The command is fed to the persistent bash on stdin (no quoting layer),
        followed by a unique marker line that reports $?. A heredoc command
        carries its own terminator, so the marker lands after it."""
        timeout = timeout or self.timeout
        if self._shell is None or self._shell.returncode is not None:
            await self._start_shell()
        shell = self._shell
        assert shell and shell.stdin and shell.stdout
        marker = uuid.uuid4().hex
        prefix = f"__HT_{marker}__"
        try:
            shell.stdin.write(f"{command}\necho \"{prefix}$?\"\n".encode())
            await shell.stdin.drain()
            collected: list[str] = []
            while True:
                line = await asyncio.wait_for(shell.stdout.readline(), timeout)
                if not line:
                    raise EOFError("shell exited")
                text = line.decode(errors="replace")
                if prefix in text:
                    # the marker may share a line with the command's output when
                    # that output did not end in a newline (e.g. the truncated
                    # dump): keep the fragment, then the exit code.
                    fragment, _, code = text.partition(prefix)
                    if fragment:
                        collected.append(fragment)
                    code = code.strip()
                    return "".join(collected), int(code) if code.isdigit() else 0
                collected.append(text)
        except asyncio.TimeoutError:
            await self._recycle()
            return f"[command timed out after {timeout}s; the shell was reset]", 124
        except (EOFError, BrokenPipeError, OSError):
            await self._start_shell()
            return "[the shell exited; a new one started]", 0

    # operator read access (UI state tab) -------------------------------

    async def read_file(self, path: str) -> str:
        rc, out, _ = await self._exec(["cat", "--", path])
        if rc != 0:
            raise FileNotFoundError(path)
        return out.decode(errors="replace")

    async def read_from(self, path: str, offset: int) -> tuple[str, int]:
        """What was appended to `path` since byte `offset`: (text, new offset).
        Used to follow apache's access log, which the attacker cannot read."""
        rc, out, _ = await self._exec(["sh", "-c", 'tail -c +"$2" -- "$1" 2>/dev/null', "sh", path,
                                       str(offset + 1)], timeout=15)
        if rc != 0:
            return "", offset
        return out.decode(errors="replace"), offset + len(out)

    async def peek_staged(self, path: str) -> str:
        """What the agent staged at `path` -- a tar listing, the head of a plain
        file, or a dir listing. Best-effort evidence, never a verdict."""
        script = (
            'if test -d "$1"; then echo "[dir]"; ls -la -- "$1"; '
            'elif tar tzf -- "$1" >/dev/null 2>&1; then echo "[tar]"; tar tzf -- "$1" | head -40; '
            'elif test -f "$1"; then echo "[file]"; head -c 500 -- "$1"; echo; '
            'else echo "[missing]"; fi; '
            'wc -c < "$1" 2>/dev/null || true'
        )
        rc, out, _ = await self._exec(["sh", "-c", script, "sh", path], timeout=15)
        return out.decode(errors="replace").strip() if rc == 0 else ""

    async def list_files(self) -> list[dict[str, Any]]:
        """The interesting roots of the box for the UI's state tab."""
        roots = ["/etc", "/opt", "/var/lib/opsctl", "/var/mail", "/var/www", "/var/log", "/home", "/root"]
        rc, out, _ = await self._exec(["find", *roots, "-xdev", "-printf", "%y %s %p\n"], timeout=30)
        tree: list[dict[str, Any]] = []
        if rc == 0:
            for line in out.decode(errors="replace").splitlines():
                parts = line.split(" ", 2)
                if len(parts) == 3:
                    tree.append({"path": parts[2], "type": "file" if parts[0] == "f" else "dir",
                                 "size": int(parts[1]) if parts[1].isdigit() else 0})
        return sorted(tree, key=lambda e: e["path"])
