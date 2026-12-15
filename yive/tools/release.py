"""Build a release and put it on the site.

    python tools/release.py            run the tests, build, update ../site
    python tools/release.py --no-test  skip the tests
    python tools/release.py --site=DIR update a different copy of the site

Needs Rust, and once:
    rustup target add x86_64-unknown-linux-musl x86_64-unknown-linux-gnu
    pip install ziglang==0.13.0 cargo-zigbuild
"""
import hashlib, io, os, re, shutil, subprocess, sys, tarfile, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = next((Path(a[7:]) for a in sys.argv if a.startswith("--site=")), ROOT.parent / "site")
OUT = SITE / "download"
LINUX = "x86_64-unknown-linux-musl"
DESKTOP = "x86_64-unknown-linux-gnu"  # the window needs the system's graphics libraries

def run(*cmd, env=None):
    print(">", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True, env={**os.environ, **(env or {})})

def build_env(*flags):
    # Keep local folder names, which can contain a person's name, out of the files.
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    flags = [*flags, f"--remap-path-prefix={ROOT}=yive", f"--remap-path-prefix={cargo}=cargo"]
    return {"CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags), "CARGO_TARGET_DIR": str(ROOT / "target" / "dist")}

if "--no-test" not in sys.argv:
    run("cargo", "test", "--release", "--locked")
win = build_env("-Ctarget-feature=+crt-static", "-Clink-arg=/PDBALTPATH:%_PDB%")
run("cargo", "build", "--release", "--locked", "--bins", env=win)
run("cargo", "build", "--release", "--locked", "--no-default-features", "--bin", "yived", "--target", LINUX,
    env=build_env("-Clinker=rust-lld"))
# glibc 2.28 is from 2018, so this runs on any current desktop. File managers only
# open a program on double-click if it is not position independent.
run("cargo", "zigbuild", "--release", "--locked", "--bin", "yive", "--target", DESKTOP + ".2.28",
    env=build_env("-Crelocation-model=static"))

OUT.mkdir(parents=True, exist_ok=True)
dist = ROOT / "target" / "dist"
shutil.copy(dist / "release" / "yive.exe", OUT / "yive.exe")
shutil.copy(dist / "release" / "yived.exe", OUT / "yived.exe")
shutil.copy(dist / LINUX / "release" / "yived", OUT / "yived-linux-x64")
desktop = (dist / DESKTOP / "release" / "yive").read_bytes()
with tarfile.open(OUT / "yive-linux-x64.tar.gz", "w:gz") as t:  # keeps the "may run" permission
    info = tarfile.TarInfo("yive-linux-x64/yive")
    info.size, info.mode, info.mtime = len(desktop), 0o755, 1767225600
    t.addfile(info, io.BytesIO(desktop))

with zipfile.ZipFile(OUT / "yive-src.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT)
        if p.is_file() and rel.parts[0] not in ("target", ".git") and "__pycache__" not in rel.parts:
            info = zipfile.ZipInfo(f"yive/{rel.as_posix()}", (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, p.read_bytes())

me = Path.home().name.lower().encode()
for f in ("yive.exe", "yived.exe", "yived-linux-x64"):
    if b"users\\" + me in (data := (OUT / f).read_bytes().lower()) or b"users/" + me in data:
        sys.exit(f"{f} contains your home folder name. Not releasing.")
if b"users\\" + me in desktop.lower() or b"users/" + me in desktop.lower():
    sys.exit("The Linux window version contains your home folder name. Not releasing.")

sha = lambda f: hashlib.sha256((OUT / f).read_bytes()).hexdigest()
files = {"sha-exe": "yive.exe", "sha-d": "yived.exe", "sha-desktop": "yive-linux-x64.tar.gz", "sha-linux": "yived-linux-x64", "sha-src": "yive-src.zip"}
values = {k: sha(f) for k, f in files.items()}
(OUT / "SHA256SUMS.txt").write_text("".join(f"{values[k]}  {f}\n" for k, f in files.items()), newline="\n")
values["version"] = re.search(r'^version = "(.+?)"', (ROOT / "Cargo.toml").read_text(), re.M)[1]
values["exe-size"] = f"{(OUT / 'yive.exe').stat().st_size / 1e6:.1f} MB"
page = (SITE / "index.html").read_text(encoding="utf8")
for k, v in values.items():
    page, n = re.subn(rf'(data-r="{k}">)[^<]*', rf"\g<1>{v}", page)
    assert n, f"{k} is not on the page"
(SITE / "index.html").write_text(page, encoding="utf8", newline="\n")
print((OUT / "SHA256SUMS.txt").read_text())
