"""Build and verify NetDock, then replace one user-local installation."""
import ctypes
import fcntl
import os
import secrets
import shlex
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "src-tauri/target"
BUNDLE = Path("release/bundle/macos/NetDock.app")
DEST = Path.home() / "Applications/NetDock.app"
IDENTIFIER = "app.netdock.desktop"
DATA = Path.home() / "Library/Application Support" / IDENTIFIER
SIGNER = "NetDock Local Desktop"
LOGIN = Path.home() / "Library/Keychains/login.keychain-db"
SIGNING = DATA / "build.keychain-db"
SECURITY = "/usr/bin/security"
SECRET = ["-a", "codesign", "-s", IDENTIFIER + ".build"]


def run(*command, **kwargs):
    subprocess.run(command, check=True, **kwargs)


def verify(app):
    if app.is_symlink() or not app.is_dir():
        raise RuntimeError(f"应用目录异常 {app}")
    plist = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    if plist.get("CFBundleIdentifier") != IDENTIFIER:
        raise RuntimeError(f"目标不是 NetDock {app}")
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)


def exchange(first, second):
    # Darwin RENAME_SWAP atomically exchanges whole directories on one volume.
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(os.fsencode(first), os.fsencode(second), 2):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def keychain_command(*args):
    # Keep the random build-keychain password out of argv and logs.
    command = shlex.join([str(a) for a in args])
    run(SECURITY, "-i", "-q", input=command + "\n", text=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def signing_password():
    saved = subprocess.run([SECURITY, "find-generic-password", *SECRET, "-w", LOGIN],
                           capture_output=True, text=True)
    if saved.returncode == 0:
        return saved.stdout.strip()
    if saved.returncode != 44 or SIGNING.exists():
        raise RuntimeError("无法打开 NetDock 构建钥匙串")
    password = secrets.token_hex(32)
    keychain_command("add-generic-password", *SECRET, "-w", password, LOGIN)
    return password


def create_signer(password):
    # Initialize only the new private build keychain. Neither the VPN record
    # nor any system trust settings are involved in code signing.
    pem = subprocess.check_output([
        "/opt/homebrew/bin/openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes",
        "-subj", "/CN=" + SIGNER, "-days", "3650", "-sha256",
        "-addext", "extendedKeyUsage=codeSigning", "-addext", "keyUsage=digitalSignature",
        "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "-", "-out", "-",
    ], stderr=subprocess.DEVNULL)
    keychain_command("create-keychain", "-p", password, SIGNING)
    try:
        SIGNING.chmod(0o600)
        keychain_command("unlock-keychain", "-p", password, SIGNING)
        run(SECURITY, "import", "/dev/stdin", "-f", "pemseq", "-k", SIGNING,
            "-x", "-T", "/usr/bin/codesign", input=pem)
        keychain_command("set-key-partition-list", "-S", "apple-tool:,apple:",
                         "-t", "private", "-s", "-k", password, SIGNING)
    except BaseException:
        run(SECURITY, "delete-keychain", SIGNING)
        raise


def sign_local(bundle):
    password = signing_password()
    if not SIGNING.exists():
        create_signer(password)
    keychain_command("unlock-keychain", "-p", password, SIGNING)

    def search_list():
        return shlex.split(subprocess.check_output(
            [SECURITY, "list-keychains", "-d", "user"], text=True))

    # codesign needs the signing keychain on the search list even with --keychain.
    added = str(SIGNING) not in search_list()
    try:
        if added:
            run(SECURITY, "list-keychains", "-d", "user", "-s", *search_list(), SIGNING)
        run("/usr/bin/codesign", "--keychain", SIGNING, "--force", "--options",
            "runtime", "--sign", SIGNER, bundle)
    finally:
        if added:
            current = [k for k in search_list() if k != str(SIGNING)]
            run(SECURITY, "list-keychains", "-d", "user", "-s", *current)
        run(SECURITY, "lock-keychain", SIGNING)


def install(bundle):
    DEST.parent.mkdir(parents=True, exist_ok=True)
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (DATA / "update.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sign_local(bundle)
        verify(bundle)
        replace_app(bundle)
        shutil.rmtree(bundle)
    print(f"已安装 {DEST}。从菜单栏退出后重新打开即可。")


def replace_app(bundle):
    if DEST.is_symlink():
        raise RuntimeError("安装路径是符号链接，请核对目标")
    # The running client still needs its signed resources while it restores
    # proxy settings on exit. Retain that bundle outside Launch Services.
    def in_use(path):
        # ps retains the launch path after an atomic swap. Match the open file.
        return subprocess.run(["/usr/sbin/lsof", "-n", "-t", path / "Contents/MacOS/netdock"],
                              capture_output=True).returncode == 0

    for old in DATA.glob("running-*.bundle"):
        if not in_use(old):
            verify(old)
            shutil.rmtree(old)
    with tempfile.TemporaryDirectory(dir=DATA) as tmp:
        stage = Path(tmp) / "NetDock.bundle"
        run("/usr/bin/ditto", bundle, stage)
        verify(stage)
        if DEST.exists():
            verify(DEST)
            exchange(stage, DEST)
            try:
                verify(DEST)
                if in_use(stage):
                    stage.rename(DATA / ("running-" + Path(tmp).name + ".bundle"))
            except BaseException:
                exchange(stage, DEST)
                raise
        else:
            stage.rename(DEST)


def main():
    env = os.environ.copy()
    target = Path(env.get("CARGO_TARGET_DIR") or DEFAULT).resolve()
    # Protect the first upgrade from older builds launched inside target/.
    processes = subprocess.check_output(["/bin/ps", "-axo", "comm="], text=True)
    if str(target / BUNDLE / "Contents/MacOS/netdock") in processes:
        target = target / "mac-upgrade"
    env["CARGO_TARGET_DIR"] = str(target)
    bundle = target / BUNDLE
    if bundle.is_symlink() or bundle.resolve() != bundle or bundle == DEST:
        raise RuntimeError("构建临时目录异常")
    run("tauri", "build", "--bundles", "app", cwd=ROOT, env=env)
    installer = ROOT / "scripts/install-mac-service.py"
    shutil.copyfile(installer, bundle / "Contents/Resources/install-mac-service.py")
    if env.get("CI"):
        run("/usr/bin/codesign", "--force", "--options", "runtime", "--sign", "-", bundle)
        verify(bundle)
    else:
        install(bundle)


if __name__ == "__main__":
    DEFAULT.mkdir(parents=True, exist_ok=True)
    with (DEFAULT / ".mac-build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        main()
