"""Render the TrueNAS Apps manifest from the same Compose definition used in development."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def render(image):
    if not re.fullmatch(r"ghcr\.io/[a-z0-9._-]+/[a-z0-9._-]+(?:@sha256:[a-f0-9]{64}|:main|:sha-[a-f0-9]{40})", image):
        raise ValueError("Expected a GHCR image digest or Portman release tag")
    source = (ROOT / "compose.yaml").read_text()
    replacements = {
        "name: portman-unified\n": "",
        "${PORTMAN_IMAGE:-portman-unified:review}": image,
        "${PORTMAN_BIND:-127.0.0.1}": '"127.0.0.1"',
        "${PORTMAN_PORT:-8780}": '"8780"',
        "${PORTMAN_ORIGIN:-}": '""',
        "  core-data:\n": "  core-data:\n    external: true\n    name: portman-unified-core-data\n",
    }
    for old, new in replacements.items():
        if source.count(old) != 1:
            raise ValueError(f"Compose template changed at {old!r}")
        source = source.replace(old, new)
    return source


if __name__ == "__main__":
    print(render(sys.argv[1]), end="")
