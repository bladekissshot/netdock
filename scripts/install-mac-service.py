#!/usr/bin/python3 -I
"""Install the local NetDock build as a restricted launchd network helper."""
import fcntl
import hashlib
import json
import re
import socket
import os
from pathlib import Path
import plistlib
import pwd
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

APP = Path.home() / "Applications/NetDock.app"
LABEL = "app.netdock.desktop"
BASE = Path("/Library/PrivilegedHelperTools") / LABEL
PLIST = Path("/Library/LaunchDaemons") / (LABEL + ".plist")
DAEMON = BASE / "NetDock.bundle/Contents/MacOS/netdock"
AGENT = Path.home() / "Library/LaunchAgents" / (LABEL + ".login.plist")
OC = Path("/opt/homebrew/bin/openconnect")
SCRIPT = Path("/opt/homebrew/etc/vpnc/vpnc-script")
LAUNCH = "/bin/launchctl"
SERVICE = "system/" + LABEL
APP_EXE = APP / "Contents/MacOS/netdock"
DATA = Path.home() / "Library/Application Support" / LABEL


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def linked(binary):
    lines = subprocess.check_output(["/usr/bin/otool", "-L", binary], text=True)
    return [line.strip().split(" (compatibility")[0] for line in lines.splitlines()[1:]]


def require(value, message):
    if not value:
        raise RuntimeError(message)


def package_vpn(directory):
    # Homebrew is writable by its owner. Pin private, relocated copies of
    # the installed CLI and every non-system dependency for root execution.
    directory.mkdir()
    pending = [OC.resolve(strict=True)]
    copied = {}
    while pending:
        source = pending.pop()
        dest = directory / source.name
        if dest in copied:
            require(copied[dest] == source, "VPN 依赖重名")
            continue
        copied[dest] = source
        shutil.copyfile(source, dest)
        dest.chmod(0o755)
        edits = []
        if source.suffix == ".dylib":
            edits += ["-id", "@loader_path/" + dest.name]
        for key in linked(source):
            if key.startswith(("/usr/lib/", "/System/Library/")):
                continue
            require(key.startswith("/opt/homebrew/"), "未知的 VPN 动态库路径")
            dependency = Path(key).resolve(strict=True)
            require(dependency.is_relative_to("/opt/homebrew/"), "动态库路径不属于 Homebrew")
            if dependency != source:
                edits += ["-change", key, "@loader_path/" + dependency.name]
                pending.append(dependency)
        if edits:
            run("/usr/bin/install_name_tool", *edits, dest, stderr=subprocess.PIPE)
        run("/usr/bin/codesign", "--force", "--sign", "-", dest, stderr=subprocess.PIPE)
        require(all(p.startswith(("/usr/lib/", "/System/Library/", "@loader_path/"))
                    for p in linked(dest)), "VPN 动态库没有完成隔离")
    shutil.copyfile(SCRIPT, directory / "vpnc-script")
    (directory / "vpnc-script").chmod(0o755)
    run(directory / "openconnect", "--version", env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        stdout=subprocess.DEVNULL)


def make_stage(directory, source=APP):
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", source)
    bundle = directory / "NetDock.bundle"
    run("/usr/bin/ditto", source, bundle)
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", bundle)
    package_vpn(directory / "oc")
    (directory / "vault-v1").touch()


def digest(directory):
    check = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "服务包不接受符号链接")
        if path.is_file():
            check.update(os.fsencode(path.relative_to(directory)))
            check.update(hashlib.sha256(path.read_bytes()).digest())
    return check.hexdigest()


def loaded(label):
    return subprocess.run([LAUNCH, "print", label], capture_output=True).returncode == 0


def stop(label):
    if loaded(label):
        run(LAUNCH, "bootout", label)
        for _ in range(100):
            if not loaded(label):
                return
            time.sleep(.2)
        raise RuntimeError("等待旧服务退出超时")


def atomic(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def install_root(stage, expected):
    uid = stage.stat().st_uid
    require(uid >= 501 and os.geteuid() == 0 and not stage.is_symlink(), "需要当前用户的管理员授权")
    require(not stage.stat().st_mode & 0o077, "安装临时目录权限异常")
    require(not BASE.is_symlink() and not PLIST.is_symlink(), "安装路径异常")
    config = {"Label": LABEL, "ProgramArguments": [str(DAEMON), "--netdock-service", str(uid)],
              "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 5,
              "ProcessType": "Background", "Umask": 0o077}
    old = PLIST.read_bytes() if PLIST.exists() else None
    if old:
        require(plistlib.loads(old)["ProgramArguments"] == config["ProgramArguments"],
                "已有其他用户的常驻服务")
    require(not BASE.exists() or old, "目标目录已被占用")
    with tempfile.TemporaryDirectory(dir=BASE.parent) as tmp:
        staging = Path(tmp) / "install"
        shutil.copytree(stage, staging, symlinks=True, copy_function=shutil.copyfile)
        require(digest(staging) == expected, "安装文件已变动")
        staging.chmod(0o755)
        for path in staging.rglob("*"):
            path.chmod(0o755 if path.is_dir() or path.name in ("netdock","openconnect","vpnc-script","sing-box")
                       or path.suffix == ".dylib" else 0o644)
        run("/usr/bin/codesign", "--verify", "--deep", "--strict", staging / "NetDock.bundle")
        previous = Path(tmp) / "previous"
        if old:
            stop(SERVICE)
        if BASE.exists():
            BASE.rename(previous)
        try:
            staging.rename(BASE)
            atomic(PLIST, plistlib.dumps(config), 0o644)
            run(LAUNCH,"enable",SERVICE)
            run(LAUNCH,"bootstrap","system",PLIST)
            gid = pwd.getpwuid(uid).pw_gid
            for _ in range(60):
                # A stale socket can survive the old job. Probe the new daemon
                # as its client uid while the rollback copy is still available.
                if subprocess.run([DAEMON, "--netdock-service-status"], user=uid, group=gid,
                                  extra_groups=[], capture_output=True).returncode == 0:
                    return
                time.sleep(.2)
            raise RuntimeError("常驻服务未启动")
        except BaseException:
            stop(SERVICE)
            if BASE.exists():
                BASE.rename(staging)
            if previous.exists():
                previous.rename(BASE)
            if old:
                atomic(PLIST,old,0o644)
                run(LAUNCH,"bootstrap","system",PLIST)
            else:
                PLIST.unlink(missing_ok=True)
            raise


def login_agent():
    AGENT.parent.mkdir(exist_ok=True,parents=True)
    config = {"Label": LABEL+".login", "ProgramArguments": [str(APP_EXE), "--background"],
              "RunAtLoad": True, "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 15,
              "LimitLoadToSessionType": "Aqua"}
    atomic(AGENT, plistlib.dumps(config), 0o600)
    run(LAUNCH, "enable", "gui/%d/%s.login" % (os.getuid(), LABEL))


def endpoints_ready():
    directory = Path.home() / "Library/Application Support" / LABEL / "singbox"
    plan = json.loads((directory / "plan.json").read_bytes())
    with open(directory / "startup.json", "rb") as stream:
        if not json.load(stream)["autoConnect"]:
            return True
    if plan["tun"] and b"inet 172.30.254.1 " not in subprocess.check_output(["/sbin/ifconfig", "-a"]):
        return False
    if plan["systemProxy"]:
        settings = subprocess.check_output(["/usr/sbin/scutil", "--proxy"], text=True)
        for protocol in ("HTTP", "HTTPS"):
            for name, value in [("Enable",1), ("Proxy","127.0.0.1"), ("Port",plan["port"])]:
                pattern = rf"(?m)^\s*{protocol}{name}\s*:\s*{re.escape(str(value))}\s*$"
                if not re.search(pattern, settings):
                    return False
    for port in (plan["port"],plan["ispPort"]):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
                conn.sendall(b"\x05\x01\x00")
                if conn.recv(2,socket.MSG_WAITALL) != b"\x05\x00":
                    return False
        except OSError:
            return False
    return True


def wait_for_exit():
    print("请保存工作，在屏幕右上角 NetDock 菜单点「退出并断开托管连接」。"
          "本终端会启动新版，VPN 和代理会短暂重连。", flush=True)
    for _ in range(360):
        processes = subprocess.check_output(["/bin/ps","-axo","comm="],text=True)
        if str(APP_EXE) not in processes:
            break
        time.sleep(.5)
    else:
        raise RuntimeError("旧实例仍在运行，已保留当前会话")


def restart():
    domain = "gui/%d" % os.getuid()
    job = domain + "/" + LABEL + ".login"
    run(APP_EXE, "--netdock-service-status")
    wait_for_exit()
    # Refresh launchd's cached launch constraint after swapping an ad-hoc build.
    stop(job)
    run(LAUNCH, "bootstrap", domain, AGENT)
    print("新版已启动，正在检查托管状态。", flush=True)
    for _ in range(100):
        status = subprocess.check_output([LAUNCH, "print", job], text=True)
        if "state = running" in status and endpoints_ready():
            break
        time.sleep(1)
    else:
        raise RuntimeError("请打开 NetDock 核对 VPN 和代理状态。")
    print("桌面和代理检查通过。")
    run("/usr/bin/open",APP)


def main():
    if len(sys.argv)==4 and sys.argv[1]=="--root":
        install_root(Path(sys.argv[2]),sys.argv[3])
        return
    require(os.getuid()!=0, "请以登录用户身份运行")
    if sys.argv[1:] == ["--restart"]:
        restart()
        return
    require(sys.argv[1:] in ([], ["--check"], ["--authorize"]), "未知参数")
    if sys.argv[1:] == ["--check"]:
        with tempfile.TemporaryDirectory() as tmp:
            make_stage(Path(tmp))
            print("NetDock 和 VPN 运行库检查通过")
        return
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (DATA / "update.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        install_service()


def install_service():
    if subprocess.run([APP_EXE,"--netdock-service-status"],capture_output=True).returncode:
        with tempfile.TemporaryDirectory() as tmp:
            print("准备已签名的 NetDock 和独立 VPN 组件…", flush=True)
            make_stage(Path(tmp))
            print("安装系统常驻服务。请按提示输入本机管理员密码。",flush=True)
            command = ["/usr/bin/python3", "-I", str(Path(__file__).resolve()),
                       "--root", tmp, digest(Path(tmp))]
            if sys.argv[1:] == ["--authorize"]:
                # Request the OS administrator dialog for this one install.
                # No password is read, stored, or passed by this installer.
                script = 'on run argv\n do shell script (item 1 of argv) with administrator privileges\nend run'
                run("/usr/bin/osascript", "-e", script, shlex.join(command))
            else:
                run("/usr/bin/sudo", *command)
        # A stale socket path can outlive its old listener across a launchd upgrade.
        for _ in range(60):
            if not subprocess.run([APP_EXE, "--netdock-service-status"], capture_output=True).returncode:
                break
            time.sleep(.5)
        else:
            raise RuntimeError("更新后的常驻服务没有响应。")
    login_agent()
    print("常驻服务已启用。下次登录自动打开 NetDock 并恢复连接。")


if __name__=="__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"NetDock 安装未完成。{error}")
