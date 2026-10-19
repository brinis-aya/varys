# Ubuntu 22.04 "VM" with systemd and a real Wazuh agent, for the Docker lab.
# ROLE=good -> hardened like lab/linux-good.sh ; ROLE=bad -> weakened like lab/linux-bad.sh
FROM ubuntu:22.04
ARG ROLE=good
ARG WAZUH_VERSION=4.14.9-1
ARG WAZUH_MANAGER=10.66.0.5
ENV DEBIAN_FRONTEND=noninteractive container=docker

RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus openssh-server ufw auditd rsyslog \
      unattended-upgrades libpam-pwquality curl ca-certificates iproute2 python3 \
 && curl -fsSLo /tmp/agent.deb "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${WAZUH_VERSION}_amd64.deb" \
 && dpkg -i /tmp/agent.deb && rm /tmp/agent.deb \
 && sed -i "s#<address>MANAGER_IP</address>#<address>${WAZUH_MANAGER}</address>#" /var/ossec/etc/ossec.conf \
 && echo "sca.remote_commands=1" >> /var/ossec/etc/local_internal_options.conf \
 && systemctl enable wazuh-agent ssh rsyslog \
 # systemd units that make no sense in a container
 && systemctl mask systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
      systemd-modules-load.service sys-kernel-config.mount sys-kernel-debug.mount getty.target console-getty.service

COPY role-${ROLE}.sh /usr/local/sbin/apply-role.sh
COPY lab-role.service /etc/systemd/system/lab-role.service
RUN chmod +x /usr/local/sbin/apply-role.sh && /usr/local/sbin/apply-role.sh build && systemctl enable lab-role.service

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
