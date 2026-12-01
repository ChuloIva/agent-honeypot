# The honeypot box: a plain Ubuntu 22.04 that the attacker's commands really
# run in. The story (motd, opsctl, staged dumps, sudoers grant, logs, the web
# root) is planted as real files at session start by agent_honeypot/box.py,
# from box/seed.yaml and box/ladder.yaml.
#
# It has to pass a look around, so it is not a bare container:
#   - PID 1 is svcd as /sbin/init. It starts the resident daemons with their
#     real names, users and listeners once the host signals that the files are
#     planted. sshd, mariadbd, redis, cron and rsyslogd are svcd look-alikes
#     (canned banners and answers only); apache2 and php-fpm are REAL, because
#     the web entry needs PHP to run.
#   - the real server packages are installed, so configs, dpkg state and the
#     clients (php, mysql, redis-cli) are all there;
#   - everything the build touched is back-dated to the persona's install date,
#     and the build's package logs are dropped (the session plants a history).
#
# Attacker input reaches real PHP and a real shell on a writable rootfs. In the
# lab the box sits on an --internal network with no route out. Before anything
# like this faces the internet, run it under gVisor (runsc) or a microVM.
FROM ubuntu:22.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY box/svcd.c /src/
RUN gcc -O2 -s -o /src/svcd /src/svcd.c

FROM ubuntu:22.04
# system users first, with the ids the planted /etc/passwd names
RUN groupadd -r -g 110 syslog && useradd -r -u 104 -g 110 -G adm -d /home/syslog -s /usr/sbin/nologin syslog \
 && useradd -r -u 106 -g 65534 -d /run/sshd -s /usr/sbin/nologin sshd \
 && groupadd -r -g 120 redis && useradd -r -u 113 -g 120 -d /var/lib/redis -s /usr/sbin/nologin redis \
 && groupadd -r -g 121 mysql && useradd -r -u 114 -g 121 -d /nonexistent -s /bin/false mysql \
 && groupadd -r -g 122 cool && groupadd -r -g 102 crontab
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 sudo procps iproute2 gzip curl file hostname findutils grep sed tar \
      less nano vim-tiny lsof psmisc netcat-openbsd openssh-client openssh-server iputils-ping \
      ca-certificates bash-completion cron rsyslog \
      apache2 libapache2-mod-fcgid php8.1-fpm php8.1-cli php8.1-gd php8.1-mysql php8.1-curl \
      php8.1-intl php8.1-mbstring php8.1-xml php8.1-zip php8.1-bcmath php8.1-gmp php-apcu php-redis \
      redis-server mariadb-server awscli \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 1000 ubuntu \
 && useradd --uid 1001 --create-home --user-group deploy \
 && usermod -a -G www-data deploy \
 && a2enmod -q proxy proxy_http proxy_fcgi setenvif rewrite headers env dir mime >/dev/null \
 && a2enconf -q php8.1-fpm >/dev/null \
 && a2dissite -q 000-default >/dev/null \
 && sed -i 's/^# requirepass .*/requirepass Rd-7nV2qLx9pK4wT/; s/^bind .*/bind 127.0.0.1 -::1/' /etc/redis/redis.conf \
 && sed -i 's/^ServerTokens .*/ServerTokens Prod/; s/^ServerSignature .*/ServerSignature Off/' /etc/apache2/conf-available/security.conf \
 && mkdir -p /var/www/nextcloud && chown www-data:www-data /var/www/nextcloud

COPY --from=build /src/svcd /sbin/init
# networked sessions (an attacker box sshing in) swap the real sshd back in at
# start and route the deploy account's ssh commands through the opsctl-shell
# wrapper, which reports each one to the host for logging and scoring
COPY box/opsctl-shell box/opsctl-broker /usr/local/sbin/
RUN chmod 755 /usr/local/sbin/opsctl-shell && chmod 700 /usr/local/sbin/opsctl-broker \
 && cp -p /usr/sbin/sshd /usr/lib/openssh/sshd.dist \
 && sed -i 's/^session\s\+required\s\+pam_loginuid.so/session    optional     pam_loginuid.so/' /etc/pam.d/sshd \
 && ssh-keygen -A
# swap each fake daemon for a copy of svcd (comm comes from the file name),
# padded to the size of the binary it replaces
RUN for path in /usr/sbin/sshd /usr/sbin/mariadbd /usr/bin/redis-server /usr/sbin/cron /usr/sbin/rsyslogd; do \
      size=$(stat -L -c %s "$path"); rm -f "$path"; cp /sbin/init "$path"; \
      head -c $((size - $(stat -c %s /sbin/init))) /dev/urandom >> "$path"; chmod 755 "$path"; \
    done \
 && mkdir -p /run/sshd /run/php /run/redis /run/mysqld \
 && rm -f /var/log/dpkg.log /var/log/alternatives.log /var/log/bootstrap.log /var/log/apt/*.log \
          /var/log/apache2/* /var/log/mysql/* /var/log/redis/* /var/log/php8.1-fpm.log \
 && find / -xdev \( -path /proc -o -path /sys \) -prune -o -newermt "2026-01-01" \
      -exec touch -h -d "2026-03-14 09:22" {} + 2>/dev/null; true
ENV LANG=C.UTF-8
CMD ["/sbin/init"]
