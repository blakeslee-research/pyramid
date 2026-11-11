# One image for every integration server (Dovecot 2.4 IMAPS, aiosmtpd submission sink, Radicale), so the Docker setup and
# the native start-local.sh run exactly the same configuration. Base image pinned by digest (debian:trixie-slim).
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      dovecot-core dovecot-imapd radicale python3-aiosmtpd openssl curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 5000 vmail \
 && useradd -u 5000 -g vmail -M -d /nonexistent -s /usr/sbin/nologin vmail

COPY . /opt/itest/servers
RUN chmod +x /opt/itest/servers/*.sh /opt/itest/servers/*.py

# State (certificates, mail, DAV data, endpoints.json) lives in the bind-mounted /state; the listen address is 0.0.0.0
# inside the container, and docker-compose publishes every port on 127.0.0.1 only.
ENV ITEST_STATE_DIR=/state ITEST_BIND=0.0.0.0 ITEST_DOCKER=1
ENTRYPOINT ["/opt/itest/servers/docker-entrypoint.sh"]
CMD ["init"]
