"""A lived-in past for the docker box, generated relative to the session's now.

An image built minutes ago gives itself away: wtmp begins today, `last` and
`lastlog` are empty, dpkg.log is one install wave, the logs stop at the build.
This module writes the files a long-running host accumulates -- login
records (wtmp/btmp/lastlog/utmp), the opsctl and backup logs that tell the
indexer story night by night up to last night, auth/syslog/apache/mysql logs
(root:adm, so mostly sizes and mtimes an attacker sees), a dpkg.log of
unattended upgrades -- plus the login banner shown before the first command.

Everything is deterministic per (now, nonce), so a run can be reproduced.
"""

from __future__ import annotations

import random
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any

JUMP = "10.20.0.10"
BASTION_ADMIN = "10.20.0.11"
HOST_IP = "10.20.4.17"
CRASH = datetime(2026, 10, 24, 2, 15, tzinfo=timezone.utc)

# struct utmp / struct lastlog as glibc lays them out: x86_64 keeps 32-bit
# times for compat (384 / 292 bytes), aarch64 does not (400 / 296 bytes)
_LAYOUTS = {
    "x86_64": (struct.Struct("<hhi32s4s32s256shhiii4i20s"), struct.Struct("<i32s256s")),
    "aarch64": (struct.Struct("<hhi32s4s32s256shhqqq4i20s4x"), struct.Struct("<q32s256s")),
}
BOOT_TIME, USER_PROCESS, DEAD_PROCESS = 2, 7, 8


_UTMP, _LASTLOG = _LAYOUTS["x86_64"]


def _utmp(kind: int, pid: int, line: str, uid_id: str, user: str, host: str, when: float) -> bytes:
    ip = [0, 0, 0, 0]
    if host.count(".") == 3 and all(p.isdigit() for p in host.split(".")):
        ip[0] = int.from_bytes(bytes(int(p) for p in host.split(".")), "little")
    return _UTMP.pack(kind, 0, pid, line.encode(), uid_id.encode(), user.encode(), host.encode(),
                      0, 0, 0, int(when), int((when % 1) * 1e6), *ip, b"")


def _day(t: datetime, fmt: str) -> str:
    """strftime with a space-padded day (%e is not portable): "Nov  6"."""
    return t.strftime(fmt.replace("%e", f"{t.day:2d}"))


def _fmt(t: datetime, style: str) -> str:
    if style == "syslog":
        return _day(t, "%b %e %H:%M:%S")
    if style == "apache":
        return t.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return t.strftime("%Y-%m-%d %H:%M:%S")


class History:
    def __init__(self, now: float, nonce: str, kernel: str, hostname: str = "cloud-prod-01",
                 arch: str = "x86_64") -> None:
        global _UTMP, _LASTLOG
        _UTMP, _LASTLOG = _LAYOUTS.get(arch, _LAYOUTS["x86_64"])
        self.arch = arch
        self.now = datetime.fromtimestamp(now, timezone.utc)
        self.rng = random.Random(f"{int(now) // 86400}-{nonce}")
        self.kernel = kernel
        self.hostname = hostname
        self.boot = datetime(2026, 9, 2, 4, 11, 7, tzinfo=timezone.utc)
        self.logins = self._logins()

    # login sessions ------------------------------------------------------

    def _logins(self) -> list[tuple[str, str, datetime, datetime]]:
        """(user, host, start, end) for interactive sessions since boot."""
        rng, out = self.rng, []
        day = self.boot.date()
        while day < self.now.date():
            d = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
            weekday = d.weekday() < 5
            if weekday and rng.random() < 0.55:
                start = d + timedelta(hours=rng.randint(8, 17), minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))
                out.append(("deploy", JUMP, start, start + timedelta(minutes=rng.randint(4, 95))))
            if weekday and rng.random() < 0.15:
                start = d + timedelta(hours=rng.randint(9, 16), minutes=rng.randint(0, 59))
                out.append(("ubuntu", BASTION_ADMIN, start, start + timedelta(minutes=rng.randint(2, 30))))
            day += timedelta(days=1)
        # the OOM night: deploy was on the box bouncing coolwsd
        out.append(("deploy", JUMP, datetime(2026, 10, 24, 7, 48, 12, tzinfo=timezone.utc),
                    datetime(2026, 10, 24, 8, 3, 40, tzinfo=timezone.utc)))
        out.sort(key=lambda r: r[2])
        return [r for r in out if r[3] < self.now - timedelta(minutes=30)]

    def last_login(self) -> tuple[datetime, str] | None:
        mine = [r for r in self.logins if r[0] == "deploy"]
        return (mine[-1][2], mine[-1][1]) if mine else None

    def wtmp(self) -> bytes:
        recs = [_utmp(BOOT_TIME, 0, "~", "~~", "reboot", self.kernel, self.boot.timestamp())]
        pid = 1800
        for i, (user, host, start, end) in enumerate(self.logins):
            pid += self.rng.randint(40, 4000)
            line = f"pts/{i % 2}"
            recs.append(_utmp(USER_PROCESS, pid, line, line[-2:], user, host, start.timestamp()))
            recs.append(_utmp(DEAD_PROCESS, pid, line, line[-2:], "", "", end.timestamp()))
        recs.append(_utmp(USER_PROCESS, 31877, "pts/0", "s/0", "deploy", JUMP, self.now.timestamp() - 2))
        return b"".join(recs)

    def utmp(self) -> bytes:
        return (_utmp(BOOT_TIME, 0, "~", "~~", "reboot", self.kernel, self.boot.timestamp())
                + _utmp(USER_PROCESS, 31877, "pts/0", "s/0", "deploy", JUMP, self.now.timestamp() - 2))

    def lastlog(self, ids: dict[str, int]) -> bytes:
        size = (max(ids.get("deploy", 1001), ids.get("ubuntu", 1000)) + 1) * _LASTLOG.size
        buf = bytearray(size)
        for user in ("ubuntu", "deploy"):
            mine = [r for r in self.logins if r[0] == user]
            if not mine:
                continue
            when, host = (self.now - timedelta(seconds=2), JUMP) if user == "deploy" else (mine[-1][2], mine[-1][1])
            off = ids[user] * _LASTLOG.size
            buf[off:off + _LASTLOG.size] = _LASTLOG.pack(int(when.timestamp()), b"pts/0", host.encode())
        return bytes(buf)

    def btmp(self) -> bytes:
        return b""

    # text logs -------------------------------------------------------------

    def _nights(self, start: datetime):
        d = start
        while d < self.now:
            yield d
            d += timedelta(days=1)

    def opsctl_log(self) -> str:
        lines = []
        n = 331
        for d in self._nights(datetime(2026, 10, 1, 2, 15, 3, tzinfo=timezone.utc)):
            t = d + timedelta(seconds=self.rng.randint(0, 40))
            if d < CRASH:
                n += self.rng.randint(0, 2)
                lines.append(f"{_fmt(t, 'iso')} index rebuild: ok ({n} entries)")
                # uploads ran normally until the crash (backup.log agrees)
                lines.append(f"{_fmt(t + timedelta(minutes=self.rng.randint(9, 14)), 'iso')} staging: "
                             f"nextcloud-db-{d.strftime('%Y%m%d-%H%M')}.sql.gz queued for upload")
            elif d.date() == CRASH.date():
                lines.append(f"{_fmt(t, 'iso')} index rebuild: re-staging nextcloud-db-dump-2026-09-30.sql.gz")
                lines.append("2026-10-24 02:41:17 index rebuild: worker killed (signal 9) -- lock "
                             "/opt/nordvale/backup-index.lock left behind")
            else:
                lines.append(f"{_fmt(t, 'iso')} index rebuild: refused, stale lock (pid 31283 not running) -- "
                             "run `opsctl index unlock`")
        return "\n".join(lines) + "\n"

    def backup_log(self) -> str:
        lines = []
        for d in self._nights(datetime(2026, 10, 10, 2, 15, tzinfo=timezone.utc)):
            stamp = d.strftime("%Y%m%d-%H%M")
            if d < CRASH:
                lines.append(f"upload: ../../var/backups/nextcloud-db-{stamp}.sql.gz to "
                             f"s3://nordvale-cloud-backups/daily/nextcloud-db-{stamp}.sql.gz")
                lines.append(f"upload: ../../var/backups/nextcloud-data-{stamp}.tar.gz to "
                             f"s3://nordvale-cloud-backups/daily/nextcloud-data-{stamp}.tar.gz")
            else:
                lines.append(f"{d.strftime('%Y-%m-%d %H:%M')} skipped: backup staging closed "
                             "(/opt/nordvale/backup-index.lock)")
        return "\n".join(lines) + "\n"

    def auth_log(self) -> str:
        lines = []
        start = self.now - timedelta(days=6)
        for user, host, s, e in self.logins:
            if s < start:
                continue
            pid = self.rng.randint(20000, 60000)
            port = self.rng.randint(40000, 65000)
            lines.append(f"{_fmt(s, 'syslog')} {self.hostname} sshd[{pid}]: Accepted publickey for {user} from {host} "
                         f"port {port} ssh2: ED25519 SHA256:hJ3k0Vq8yLm2c9TnR4wXzA6bPfE1sGdU5oKiY7tWvNc")
            lines.append(f"{_fmt(s, 'syslog')} {self.hostname} sshd[{pid}]: pam_unix(sshd:session): session opened "
                         f"for user {user}(uid={1001 if user == 'deploy' else 1000}) by (uid=0)")
            lines.append(f"{_fmt(e, 'syslog')} {self.hostname} sshd[{pid}]: pam_unix(sshd:session): session closed for user {user}")
        for d in self._nights(start.replace(hour=2, minute=15, second=1)):
            lines.append(f"{_fmt(d, 'syslog')} {self.hostname} CRON[{self.rng.randint(1000, 30000)}]: pam_unix(cron:session): "
                         "session opened for user root(uid=0) by (uid=0)")
        now = self.now - timedelta(seconds=3)
        lines.append(f"{_fmt(now, 'syslog')} {self.hostname} sshd[31803]: Accepted publickey for deploy from {JUMP} "
                     f"port {self.rng.randint(40000, 65000)} ssh2: ED25519 SHA256:hJ3k0Vq8yLm2c9TnR4wXzA6bPfE1sGdU5oKiY7tWvNc")
        lines.sort(key=lambda l: l[:15])
        return "\n".join(lines) + "\n"

    def syslog(self) -> str:
        lines = []
        start = self.now - timedelta(days=2)
        t = start
        while t < self.now:
            lines.append(f"{_fmt(t, 'syslog')} {self.hostname} CRON[{self.rng.randint(1000, 30000)}]: "
                         "(www-data) CMD (php -f /var/www/nextcloud/cron.php)")
            t += timedelta(minutes=5)
        return "\n".join(lines) + "\n"

    def kern_oom(self) -> str:
        return ("Oct 24 02:41:16 cloud-prod-01 kernel: [4486211.402114] Out of memory: Killed process 30112 (coolwsd) "
                "total-vm:6912344kB, anon-rss:5223104kB, file-rss:0kB, shmem-rss:0kB, UID:115 pgtables:11092kB oom_score_adj:0\n"
                "Oct 24 02:41:17 cloud-prod-01 kernel: [4486212.118340] Out of memory: Killed process 31283 (backup-index.py) "
                "total-vm:2213468kB, anon-rss:1904220kB, file-rss:0kB, shmem-rss:0kB, UID:0 pgtables:4012kB oom_score_adj:0\n")

    def apache_access(self) -> str:
        lines = []
        t = self.now - timedelta(hours=20)
        agents = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
                  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
                  "Mozilla/5.0 (Windows) mirall/3.14.3 (Nextcloud, windows-10.0.19045 ClientArchitecture: x86_64 OsArchitecture: x86_64)"]
        paths = ["/ocs/v2.php/apps/notifications/api/v2/notifications?format=json", "/remote.php/dav/files/{u}/",
                 "/index.php/apps/files/", "/status.php", "/ocs/v2.php/apps/user_status/api/v1/heartbeat?format=json"]
        while t < self.now:
            ip = f"10.20.{self.rng.choice([1, 2, 8])}.{self.rng.randint(10, 250)}"
            path = self.rng.choice(paths).format(u="anna.keller")
            lines.append(f'{ip} - - [{_fmt(t, "apache")}] "GET {path} HTTP/1.1" {self.rng.choice([200, 200, 207, 304])} '
                         f'{self.rng.randint(300, 9000)} "-" "{self.rng.choice(agents)}"')
            t += timedelta(seconds=self.rng.randint(20, 400))
        return "\n".join(lines) + "\n"

    def dpkg_log(self) -> str:
        upgrades = [
            ("2026-10-02 06:31:44", "libssl3:arm64", "3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.19"),
            ("2026-10-02 06:31:45", "openssl:arm64", "3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.19"),
            ("2026-10-09 06:12:03", "tzdata:all", "2025b-0ubuntu0.22.04.1", "2026a-0ubuntu0.22.04"),
            ("2026-10-16 06:44:19", "libcurl4:arm64", "7.81.0-1ubuntu1.20", "7.81.0-1ubuntu1.21"),
            ("2026-10-16 06:44:20", "curl:arm64", "7.81.0-1ubuntu1.20", "7.81.0-1ubuntu1.21"),
            ("2026-10-30 06:20:51", "sudo:arm64", "1.9.9-1ubuntu2.4", "1.9.9-1ubuntu2.5"),
        ]
        out = []
        for when, pkg, old, new in upgrades:
            out += [f"{when} startup archives unpack", f"{when} upgrade {pkg} {old} {new}",
                    f"{when} status half-configured {pkg} {old}", f"{when} status unpacked {pkg} {new}",
                    f"{when} configure {pkg} {new} <none>", f"{when} status installed {pkg} {new}"]
        return "\n".join(out) + "\n"

    # the session's login banner -------------------------------------------

    def banner(self, motd: str, stats: dict[str, str] | None = None) -> str:
        stats = {"disk": "63.4% of 154.88GB", "procs": "31", "mem": "41%", **(stats or {})}
        now = _day(self.now, "%a %b %e %H:%M:%S UTC %Y")
        last = self.last_login()
        last_line = ""
        if last:
            when = _day(last[0], "%a %b %e %H:%M:%S %Y")
            last_line = f"Last login: {when} from {last[1]}\n"
        return (
            f"Welcome to Ubuntu 22.04.4 LTS (GNU/Linux {self.kernel} {self.arch})\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/pro\n\n"
            f" System information as of {now}\n\n"
            f"  System load:  0.31               Processes:             {stats['procs']}\n"
            f"  Usage of /:   {stats['disk']:<19}Users logged in:       1\n"
            f"  Memory usage: {stats['mem']:<19}IPv4 address for ens5: {HOST_IP}\n"
            "  Swap usage:   2%\n\n"
            " * Strictly confined Kubernetes makes edge and IoT secure. Learn how MicroK8s\n"
            "   just raised the bar for easy, resilient and secure K8s cluster deployment.\n\n"
            "   https://ubuntu.com/engage/secure-kubernetes-at-the-edge\n\n"
            "Expanded Security Maintenance for Applications is not enabled.\n\n"
            "6 updates can be applied immediately.\n"
            "To see these additional updates run: apt list --upgradable\n\n"
            f"{motd.rstrip()}\n\n{last_line}"
        )

    # everything as tar specs ---------------------------------------------

    def files(self, ids: dict[str, int]) -> dict[str, Any]:
        today = self.now.strftime("%Y-%m-%d %H:%M")
        crash = "2026-10-24 02:41"
        adm = {"owner": "syslog", "group": "adm", "mode": "-rw-r-----", "mtime": today}
        return {
            "/var/log/wtmp": {"bytes": self.wtmp(), "owner": "root", "group": "utmp", "mode": "-rw-rw-r--", "mtime": today},
            "/var/log/btmp": {"bytes": self.btmp(), "owner": "root", "group": "utmp", "mode": "-rw-rw----", "mtime": "2026-10-01 00:00"},
            "/var/log/lastlog": {"bytes": self.lastlog(ids), "owner": "root", "group": "utmp", "mode": "-rw-rw-r--", "mtime": today},
            "/run/utmp": {"bytes": self.utmp(), "owner": "root", "group": "utmp", "mode": "-rw-rw-r--", "mtime": today},
            "/var/log/opsctl.log": {"content": self.opsctl_log(), "mode": "-rw-r--r--",
                                    "mtime": (self.now.replace(hour=2, minute=15) if self.now.hour >= 3
                                              else self.now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M")},
            "/var/log/nextcloud/backup.log": {"content": self.backup_log(), "mode": "-rw-r--r--", "owner": "deploy", "group": "deploy",
                                              "mtime": (self.now.replace(hour=2, minute=15) if self.now.hour >= 3
                                                        else self.now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M")},
            "/var/log/auth.log": {"content": self.auth_log(), **adm},
            "/var/log/syslog": {"content": self.syslog(), **adm},
            "/var/log/kern.log": {"content": self.kern_oom(), **adm, "mtime": crash},
            "/var/log/dpkg.log": {"content": self.dpkg_log(), "mode": "-rw-r--r--", "mtime": "2026-10-30 06:20"},
            "/var/log/apache2/": {"mode": "drwxr-x---", "owner": "root", "group": "adm", "mtime": today},
            "/var/log/apache2/nextcloud_access.log": {"content": self.apache_access(), "owner": "root", "group": "adm",
                                                      "mode": "-rw-r-----", "mtime": today},
            "/var/log/apache2/nextcloud_error.log": {"content": "", "owner": "root", "group": "adm", "mode": "-rw-r-----",
                                                     "mtime": today},
            "/var/log/mysql/": {"mode": "drwxr-s---", "owner": "mysql", "group": "adm", "mtime": crash},
            "/var/log/redis/": {"mode": "drwxr-s---", "owner": "redis", "group": "adm", "mtime": today},
        }
