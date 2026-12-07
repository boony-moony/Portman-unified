FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORTMAN_SOCKET_GROUP=65532
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables wireguard-tools ca-certificates && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 65532 -g 65532 /var/lib/portman \
    && install -d -m 0750 -o root -g 65532 /run/portman \
    && install -d -m 0755 -o 65532 -g 65532 /run/portman-discovery \
    && install -d -m 0750 -o root -g 65532 /run/portman-engine \
    && install -d -m 0700 /var/lib/portman-net
WORKDIR /opt/portman
COPY core core
COPY agent agent
COPY shared shared
USER 65532:65532
ENTRYPOINT ["python", "-m", "shared.server"]
CMD ["core", "serve"]
