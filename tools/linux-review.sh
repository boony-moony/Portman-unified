#!/bin/sh
# Exercises only disposable containers and nested Linux network namespaces.
set -eu
cd "$(dirname "$0")/.."
tag=portman-unified:local-review
docker build --tag "$tag" .
docker run --rm --network none --user 0:0 --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add NET_RAW \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --mount "type=bind,src=$(pwd),dst=/source,readonly" --workdir /source \
  --entrypoint python "$tag" tests/linux_integration.py
