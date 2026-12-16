"""Package only reviewed source and deployment files, never local settings or databases."""
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
ALLOWED={".py",".js",".mjs",".css",".html",".md",".service",".sh",".conf",".yml",".yaml"}
TOP=("README.md","Dockerfile","compose.yaml","portman-truenas.yaml",".gitignore",".dockerignore")
def build(output=None):
    output=output or ROOT/"dist"/"portman-unified-review.zip"
    output.parent.mkdir(exist_ok=True,parents=True)
    files=[ROOT/n for n in TOP]
    files.append(ROOT/"tests/package.json")
    for d in ("core","agent","shared","tests","docs","tools",".github"):
        files.extend(p for p in (ROOT/d).rglob("*") if p.is_file() and p.suffix in ALLOWED and not {"__pycache__","node_modules"}.intersection(p.parts))
    with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_DEFLATED) as archive:
        for p in sorted(files):
            archive.write(p,"portman-unified/"+p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
    return output
if __name__=="__main__":
    print(build())
