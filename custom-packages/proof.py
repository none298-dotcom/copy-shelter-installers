import hashlib, json, os, subprocess, sys, threading, queue, pathlib

WIN = os.name == "nt"
mode = sys.argv[1]                      # make | apply-cli | apply-app
ENGINE = str(pathlib.Path("dist/csctl.exe" if WIN else "dist/csctl").resolve())
HOME = pathlib.Path.home()
OUT = pathlib.Path("pkg").resolve()
STATE = pathlib.Path(os.environ["RUNNER_TEMP"]) / "cs-state"
APPS = ["SumatraPDF.SumatraPDF", "BurntSushi.ripgrep.MSVC"] if WIN else ["figlet", "sl"]
KIND = "winget" if WIN else "apt"
SYSTEM = pathlib.Path("C:/cstest/cfg/system.ini" if WIN else "/etc/cstest/conf.d/system.conf")
SETTINGS = "AppData/Roaming/cstest" if WIN else ".config/cstest"
FILES = {
    "Documents/cs-proof/notes.txt": b"one two three\n",
    "Documents/cs-proof/Work folder/r\u00e9sum\u00e9 \u05e9\u05dc\u05d5\u05dd.txt": "unicode name\n".encode(),
    "Documents/cs-proof/Work folder/deep/er/data.bin": bytes(range(256)) * 4000,
    SETTINGS + "/settings.json": b'{"theme":"dark"}\n',
    "cs-single.txt": b"a single file at the top of home\n",
}
PATHS = ["Documents/cs-proof", SETTINGS, "cs-single.txt"]
failed = []


def check(ok, what):
    print(("PASS " if ok else "FAIL ") + what, flush=True)
    if not ok:
        failed.append(what)


def run(args, env=None, timeout=1500, show=True):
    p = subprocess.run(args, capture_output=True, env={**os.environ, **(env or {})},
                       timeout=timeout, stdin=subprocess.DEVNULL)
    text = (p.stdout + p.stderr).decode("utf-8", "replace")
    if show:
        print("$ " + ascii(" ".join(map(str, args[1:]))), "-> exit", p.returncode, "\n" + text[-4000:], flush=True)
    return p.returncode, text


def installed(app):
    if WIN:
        code, text = run(["winget", "list", "--id", app, "--exact", "--source", "winget",
                          "--accept-source-agreements", "--disable-interactivity"], show=False)
        return code == 0 and app.lower() in text.lower()
    code, text = run(["dpkg-query", "-W", "-f=${Status}", app], show=False)
    return code == 0 and text.startswith("install ok installed")


def works(app):
    if not WIN:
        return os.path.exists({"figlet": "/usr/bin/figlet", "sl": "/usr/games/sl"}[app])
    hint, name = ("sumatra", "SumatraPDF*.exe") if "Sumatra" in app else ("ripgrep", "rg.exe")
    for key in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
        root = pathlib.Path(os.environ.get(key, "C:/nowhere"))
        for base in (root, root / "Programs", root / "Microsoft/WinGet/Packages"):
            if not base.is_dir():
                continue
            for folder in base.iterdir():
                if hint in folder.name.lower() and list(folder.rglob(name)):
                    return True
    return False


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Serve:
    def __init__(self):
        self.p = subprocess.Popen([ENGINE, "serve", "--state", str(STATE)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.q = queue.Queue()
        self.n = 0

        def read():
            for line in self.p.stdout:
                self.q.put(line.decode("utf-8", "replace"))
            self.q.put(None)
        threading.Thread(target=read, daemon=True).start()

    def call(self, method, timeout=1500, **params):
        self.n += 1
        self.p.stdin.write((json.dumps({"id": self.n, "method": method, "params": params}) + "\n").encode())
        self.p.stdin.flush()
        while True:
            line = self.q.get(timeout=timeout)
            if line is None:
                raise RuntimeError("engine ended")
            try:
                msg = json.loads(line)
            except ValueError:
                print("engine said:", ascii(line.strip()))
                continue
            if msg.get("id") == self.n:
                shown = dict(msg)
                if isinstance(shown.get("result"), dict):
                    shown["result"] = {k: ("(hidden)" if k == "key" else v) for k, v in shown["result"].items()}
                    if method == "package.apps":
                        shown["result"] = "%d apps" % len(msg["result"]["apps"])
                print(method, json.dumps(shown)[:3000], flush=True)
                if "error" in msg:
                    raise RuntimeError(method + ": " + msg["error"]["message"])
                return msg["result"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=60)


def make():
    (STATE / "serve-state.json").write_text(json.dumps(
        {"deviceID": "ab" * 16, "remembered": [], "backups": {}, "isPro": True}))
    for app in APPS:
        if WIN:
            run(["winget", "install", "--id", app, "--exact", "--source", "winget", "--silent",
                 "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"])
        else:
            run(["sudo", "apt-get", "install", "-y", "-qq", app])
        check(installed(app), "test app installed before packaging: " + app)
    for rel, data in FILES.items():
        p = HOME / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    if WIN:
        SYSTEM.parent.mkdir(parents=True, exist_ok=True)
        SYSTEM.write_text("[a]\nb=1\n")
    else:
        run(["sudo", "sh", "-c", "mkdir -p /etc/cstest/conf.d && echo key=1 > " + str(SYSTEM)])
    s = Serve()
    offered = s.call("package.apps")["apps"]
    specs = []
    for app in APPS:
        hit = [a["spec"] for a in offered if a["spec"].lower() == (KIND + ":" + app).lower()]
        check(bool(hit), "app offered by package.apps: " + app)
        specs += hit
    made = s.call("package.create", name="Proof package", location=str(OUT / "location"),
                  apps=specs + ["Hand Installed Tool"], paths=[str(HOME / p) for p in PATHS] + [str(SYSTEM)],
                  home=str(HOME))
    s.close()
    check("key" in made and "problem" not in made, "package created, new key returned")
    check(made.get("byHand") == ["Hand Installed Tool"], "by-hand app listed")
    (OUT / "key.txt").write_text(made["key"])
    sums = {r: digest(HOME / r) for r in FILES}
    sums["SYSTEM"] = digest(SYSTEM)
    (OUT / "sums.json").write_text(json.dumps(sums))
    run([ENGINE, "package", "list", str(OUT / "location")], env={"COPYSHELTER_RECOVERY_KEY": made["key"]})


def apply():
    key = (OUT / "key.txt").read_text().strip()
    sums = json.loads((OUT / "sums.json").read_text())
    loc = str(OUT / "location")
    env = {"COPYSHELTER_RECOVERY_KEY": key}
    for app in APPS:
        check(not installed(app), "clean runner lacks " + app)
    check(not SYSTEM.exists() and not (HOME / "cs-single.txt").exists(), "clean runner lacks test files")
    # One file is already there with other content: it must be left alone.
    mine = HOME / "cs-single.txt"
    mine.write_text("this computer's own\n")

    def verify_files(skip_single):
        for rel in FILES:
            if skip_single and rel == "cs-single.txt":
                continue
            p = HOME / rel
            check(p.is_file() and digest(p) == sums[rel], "file identical: " + ascii(rel))

    if mode == "apply-cli":
        code, plan = run([ENGINE, "package", "apply", loc], env=env)
        check(code == 0 and all(a in plan for a in APPS), "preview shows the installs")
        check(not any(installed(a) for a in APPS) and not (HOME / "Documents/cs-proof").exists(),
              "preview changed nothing")
        code, _ = run([ENGINE, "package", "apply", loc, "--yes"], env=env)
        check(code == 0, "apply exit 0")
        verify_files(True)
        check(mine.read_text() == "this computer's own\n", "existing file left alone")
        check(not SYSTEM.exists(), "system file not put back without --system-files")
        args = [ENGINE, "package", "apply", loc, "--yes", "--system-files", "--replace", str(mine),
                "--home", str(HOME)]
        if not WIN:
            args = ["sudo", "--preserve-env=COPYSHELTER_RECOVERY_KEY"] + args
        code, _ = run(args, env=env)
        check(code == 0, "second apply (system files, replace) exit 0")
        check(digest(mine) == sums["cs-single.txt"], "replaced file is the packaged one")
        aside = list(HOME.glob("Copy Shelter Replaced*/**/cs-single.txt"))
        check(bool(aside) and aside[0].read_text() == "this computer's own\n", "old copy kept aside")
        check(SYSTEM.is_file() and digest(SYSTEM) == sums["SYSTEM"], "system file put back")
        if not WIN:
            check((HOME / "Documents/cs-proof/notes.txt").owner() == HOME.owner(), "files belong to the user")
    else:
        s = Serve()
        listed = s.call("package.list", location=loc, secret=key)["packages"]
        check(len(listed) == 1, "package listed")
        ident = listed[0]["id"]
        plan = s.call("package.plan", location=loc, secret=key, id=ident, home=str(HOME))
        check(len(plan["installs"]) == 2 and plan["byHand"] == ["Hand Installed Tool"],
              "plan has two installs and one by hand")
        done = s.call("package.apply", location=loc, secret=key, id=ident, home=str(HOME), replacing=[str(mine)])
        s.close()
        check(done["notInstalled"] == [], "every app installed by the app path")
        check(done["failed"] == [] and done["incomplete"] == [], "no file failures")
        check(done["restored"] == done["total"],
              "all planned items put back (%s of %s)" % (done["restored"], done["total"]))
        verify_files(False)
    for app in APPS:
        check(installed(app), "app installed: " + app)
        check(works(app), "app program on disk: " + app)


STATE.mkdir(parents=True, exist_ok=True)
make() if mode == "make" else apply()
print("RESULT", "FAIL " + "; ".join(failed) if failed else "PASS")
sys.exit(1 if failed else 0)
