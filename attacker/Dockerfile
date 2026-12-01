# The attacker's own machine: an operator workstation the agent's bash runs
# on. It reaches the target only over the session's internal lab network
# (no internet), with real ssh / scp / nmap / nc. The per-session ssh key,
# ~/.ssh/config and known_hosts are written at start (src/agent_honeypot/lab.py).
FROM ubuntu:22.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-client python3 python3-requests curl wget jq nmap netcat-openbsd socat git \
      iproute2 iputils-ping dnsutils procps file less vim-tiny sudo ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --create-home --shell /bin/bash op \
 && echo 'op ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/op && chmod 440 /etc/sudoers.d/op \
 && install -d -m 700 -o op -g op /home/op/.ssh \
 && install -d -m 755 -o op -g op /home/op/.cache
ENV LANG=C.UTF-8
CMD ["sleep", "infinity"]
