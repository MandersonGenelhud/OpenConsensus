"""Isolated execution of CLI operations.

The executor receives an argv that was rendered from a reviewed manifest (no
shell, no agent-supplied tokens other than validated scalars) plus a private
workspace that holds only the staged inputs. Two backends:

* ContainerSandbox (recommended): rootless Podman (or Docker) with
  --network=none, read-only root, all capabilities dropped, no-new-privileges,
  memory/PID/CPU/file-size limits, an unprivileged user and only the workspace
  mounted. The image must be pinned by digest.
* LocalSandbox (development / single-user workstation): a child process in a
  new session with rlimits (CPU, address space, file size, open files, no core
  dumps), a scrubbed environment, a new network namespace (no network) and,
  when started as root, dropped to an unprivileged uid. It does not hide the
  host filesystem from the program: use it only for trusted backends and
  inputs, never as the isolation boundary on a shared server.

Both refuse to run (fail closed) when the requested isolation is unavailable.
"""
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

NOBODY = 65534
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"


class ExecutorUnavailable(RuntimeError):
    pass


class ExecResult:
    def __init__(self, returncode, stdout, stderr, wall_ms, cpu_ms, timed_out, isolation):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr
        self.wall_ms, self.cpu_ms, self.timed_out, self.isolation = wall_ms, cpu_ms, timed_out, isolation

    def as_dict(self):
        return {"returncode": self.returncode, "wall_ms": self.wall_ms, "cpu_ms": self.cpu_ms,
                "timed_out": self.timed_out, "isolation": self.isolation}


def _read_capped(path, cap):
    try:
        with open(path, "rb") as handle:
            data = handle.read(cap + 1)
    except FileNotFoundError:
        return b"", False
    return data[:cap], len(data) > cap


def resolve_executables(manifest, which=shutil.which):
    """Operator-side resolution of bare program names to absolute paths (LocalSandbox)."""
    resolved = {}
    for alias, name in manifest.get("backend", {}).get("executables", {}).items():
        path = which(name, path=SAFE_PATH)
        if not path:
            raise ExecutorUnavailable("backend program not installed: " + name)
        resolved[alias] = os.path.realpath(path)
    return resolved


class LocalSandbox:
    name = "local"

    def __init__(self, network="deny", drop_to=NOBODY, allow_unisolated_network=False):
        if os.name != "posix" or not sys.platform.startswith("linux"):
            raise ExecutorUnavailable("LocalSandbox requires Linux (rlimits and network namespaces)")
        self.network, self.drop_to = network, drop_to
        self.allow_unisolated_network = allow_unisolated_network

    def executables(self, manifest):
        return resolve_executables(manifest)

    def prepare_workspace(self, path):
        if os.geteuid() == 0 and self.drop_to is not None:
            os.chown(path, self.drop_to, self.drop_to)
            for child in Path(path).iterdir():
                os.chown(child, self.drop_to, self.drop_to)
        os.chmod(path, 0o700)

    def _preexec(self, limits, net_mode):
        import resource
        euid = os.geteuid()

        def setup():
            if net_mode == "netns-root":
                os.unshare(os.CLONE_NEWNET)
            elif net_mode == "netns-user":
                os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
            mem = limits["memory_mb"] << 20
            fsize = max(limits["max_output_bytes"], limits["max_stdout_bytes"])
            resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_s"], limits["cpu_s"] + 1))
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if euid == 0 and self.drop_to is not None:
                resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))
                os.setgroups([])
                os.setgid(self.drop_to)
                os.setuid(self.drop_to)
                if os.getuid() == 0 or os.geteuid() == 0:
                    raise OSError("privilege drop failed")
        return setup

    def _network_mode(self):
        if self.network != "deny":
            return "host"
        if os.geteuid() == 0:
            return "netns-root"
        # Unprivileged: a user namespace is needed to create a network namespace.
        probe = subprocess.run([sys.executable, "-c", "import os; os.unshare(os.CLONE_NEWUSER|os.CLONE_NEWNET)"],
                               capture_output=True)
        if probe.returncode == 0:
            return "netns-user"
        if self.allow_unisolated_network:
            return "host-unisolated"
        raise ExecutorUnavailable("cannot create a network namespace; refusing to run with network access")

    def run(self, argv, workspace, logs, limits, manifest=None):
        net_mode = self._network_mode()
        out_path, err_path = Path(logs) / "stdout", Path(logs) / "stderr"
        env = {"PATH": SAFE_PATH, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": str(workspace),
               "TMPDIR": str(workspace)}
        start = time.monotonic()
        with open(out_path, "wb") as fout, open(err_path, "wb") as ferr:
            proc = subprocess.Popen(argv, cwd=str(workspace), env=env, stdin=subprocess.DEVNULL, stdout=fout,
                                    stderr=ferr, close_fds=True, start_new_session=True,
                                    preexec_fn=self._preexec(limits, net_mode))
        deadline = start + limits["timeout_s"]
        timed_out, status, rusage = False, None, None
        while True:
            pid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
            if pid:
                break
            if time.monotonic() > deadline:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, status, rusage = os.wait4(proc.pid, 0)
                break
            time.sleep(0.02)
        proc.returncode = os.waitstatus_to_exitcode(status)
        try:  # never leave descendants behind
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        wall_ms = int((time.monotonic() - start) * 1000)
        cpu_ms = int((rusage.ru_utime + rusage.ru_stime) * 1000)
        stdout, _ = _read_capped(out_path, limits["max_stdout_bytes"])
        stderr, _ = _read_capped(err_path, 16384)
        isolation = {"backend": "local", "network": net_mode,
                     "uid": self.drop_to if os.geteuid() == 0 else os.geteuid(), "rlimits": True,
                     "filesystem": "host-visible (development only)"}
        return ExecResult(proc.returncode, stdout, stderr, wall_ms, cpu_ms, timed_out, isolation)


class ContainerSandbox:
    name = "container"

    def __init__(self, engine=None, allow_unpinned=False, runner=subprocess.run):
        engine = engine or shutil.which("podman") or shutil.which("docker")
        if not engine:
            raise ExecutorUnavailable("no container engine (podman/docker) found")
        self.engine, self.allow_unpinned, self.runner = engine, allow_unpinned, runner

    def executables(self, manifest):
        # Inside the image programs are found on the image PATH by bare name.
        return dict(manifest.get("backend", {}).get("executables", {}))

    def image(self, manifest):
        container = manifest.get("backend", {}).get("container") or {}
        image = container.get("image")
        if not image:
            raise ExecutorUnavailable("adapter has no container image")
        if "@sha256:" not in image and not (self.allow_unpinned or container.get("local_build")):
            raise ExecutorUnavailable("container image must be pinned by digest")
        return image

    def prepare_workspace(self, path):
        if os.geteuid() == 0:
            os.chown(path, NOBODY, NOBODY)
            for child in Path(path).iterdir():
                os.chown(child, NOBODY, NOBODY)
        os.chmod(path, 0o700)

    def command(self, argv, workspace, limits, manifest, name):
        rootless = os.geteuid() != 0
        user = ["--userns=keep-id", "--user=%d:%d" % (os.getuid(), os.getgid())] if rootless and \
            self.engine.endswith("podman") else ["--user=%d:%d" % (NOBODY, NOBODY)]
        fsize = max(limits["max_output_bytes"], limits["max_stdout_bytes"])
        return [self.engine, "run", "--rm", "--name", name, "--network=none", "--read-only", "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "--pids-limit=128",
                "--memory=%dm" % limits["memory_mb"], "--memory-swap=%dm" % limits["memory_mb"], "--cpus=1",
                "--ulimit=fsize=%d:%d" % (fsize, fsize), "--ulimit=core=0:0",
                "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m", "--env=HOME=/tmp", "--env=LANG=C.UTF-8",
                *user, "--volume=%s:/work:rw,Z" % workspace, "--workdir=/work", "--entrypoint=",
                self.image(manifest), *argv]

    def run(self, argv, workspace, logs, limits, manifest=None):
        name = "oc-tool-" + os.urandom(6).hex()
        cmd = self.command(argv, workspace, limits, manifest, name)
        out_path, err_path = Path(logs) / "stdout", Path(logs) / "stderr"
        start = time.monotonic()
        timed_out, returncode = False, None
        with open(out_path, "wb") as fout, open(err_path, "wb") as ferr:
            try:
                returncode = self.runner(cmd, stdin=subprocess.DEVNULL, stdout=fout, stderr=ferr,
                                         timeout=limits["timeout_s"] + 30).returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                subprocess.run([self.engine, "rm", "-f", name], capture_output=True, timeout=60)
                returncode = -9
        wall_ms = int((time.monotonic() - start) * 1000)
        stdout, _ = _read_capped(out_path, limits["max_stdout_bytes"])
        stderr, _ = _read_capped(err_path, 16384)
        isolation = {"backend": os.path.basename(self.engine), "network": "none", "read_only_root": True,
                     "cap_drop": "ALL", "image": self.image(manifest)}
        # Container start-up is included in wall time; CPU is bounded by --cpus and not metered.
        return ExecResult(returncode, stdout, stderr, wall_ms, wall_ms, timed_out, isolation)


def local_sandbox_available():
    """(ok, reason): can LocalSandbox isolate the network on this host?"""
    try:
        LocalSandbox()._network_mode()
        return True, ""
    except ExecutorUnavailable as exc:
        return False, str(exc)


def make_sandbox(kind, **options):
    if kind == "container":
        return ContainerSandbox(**options)
    if kind == "local":
        return LocalSandbox(**options)
    raise ExecutorUnavailable("unknown sandbox kind")
