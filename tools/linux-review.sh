#!/bin/sh
# Exercises only disposable containers and nested Linux network namespaces.
set -eu
cd "$(dirname "$0")/.."
command -v docker >/dev/null 2>&1 || {
  echo "Docker CLI unavailable. Install Docker Desktop or Docker Engine first." >&2
  exit 1
}
attempt=0
until docker info >/dev/null 2>&1; do
  if [ "$attempt" -ge 30 ]; then
    echo "Docker engine unavailable. Check Docker Desktop and the selected Docker context." >&2
    docker info >&2 || :
    exit 1
  fi
  if [ "$attempt" -eq 0 ]; then
    echo "Waiting for Docker to start (30 retries, two seconds apart)..." >&2
  fi
  attempt=$((attempt + 1))
  sleep 2
done
tag=portman-unified:local-review
docker build --tag "$tag" .
docker run --rm --network none --user 0:0 --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add NET_RAW \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --mount "type=bind,src=$(pwd),dst=/source,readonly" --workdir /source \
  --entrypoint python "$tag" tests/linux_integration.py
