# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

"""Launch an Android Emulator on a free port."""

from __future__ import annotations

from argparse import ArgumentParser
from contextlib import suppress
from enum import Enum, auto
from io import BytesIO
from logging import DEBUG, INFO, basicConfig, getLogger
from os import environ, getenv, getpid
from pathlib import Path
from platform import system
from shutil import copy, rmtree
from socket import AF_INET, SO_REUSEADDR, SOCK_STREAM, SOL_SOCKET, socket
from subprocess import DEVNULL, Popen, TimeoutExpired, check_output, run
from tempfile import TemporaryDirectory, gettempdir
from time import perf_counter, sleep
from urllib.parse import urlparse
from xml.etree.ElementTree import (
    Element,
    SubElement,
    fromstring,
    iterparse,
    parse,
    register_namespace,
    tostring,
)

from fuzzfetch.download import download_url, get_url, iec
from fuzzfetch.extract import extract_zip

if system() == "Linux":
    from xvfbwrapper import Xvfb  # pylint: disable=import-error

__author__ = "Jesse Schwartzentruber"

# https://developer.android.com/tools/releases/build-tools
BUILD_TOOLS = "37.0.0"
EXE_SUFFIX = ".exe" if system() == "Windows" else ""
REPO_URL = "https://dl.google.com/android/repository/repository2-3.xml"
IMAGES_URL = "https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml"
LOG = getLogger(__name__)
# default namespaces used when writing package.xml (overridden by those in manifest)
MANIFEST_NS = {
    "common": "http://schemas.android.com/repository/android/common/02",
    "generic": "http://schemas.android.com/repository/android/generic/02",
    "sys-img": "http://schemas.android.com/sdk/android/repo/sys-img2/03",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
}
SD_IMG = "sdcard.img"
SD_IMG_FIRSTBOOT = f"{SD_IMG}.firstboot"
GPU_MODES = ("auto", "host", "lavapipe", "software", "swangle", "swiftshader")
DEFAULT_GPU_MODE = "swiftshader"
SYS_IMG = "android-37.0"
EMULATOR_PORT_MIN = 5554
EMULATOR_PORT_MAX = 5682
WORKING_DIR = Path(gettempdir()) / "fxpoppet-emulator"


class Snapshot(Enum):
    """System image snapshot handling modes"""

    LOAD = auto()
    NEVER = auto()
    SAVE = auto()


def init_logging(debug: bool = False) -> None:
    """Initialize logging format and level.

    Args:
        debug: Enable debug logging.

    Returns:
        None
    """
    if debug or getenv("DEBUG") == "1":
        date_fmt = None
        log_fmt = "%(asctime)s %(levelname).1s %(name)s | %(message)s"
        log_level = DEBUG
    else:
        date_fmt = "%Y-%m-%d %H:%M:%S"
        log_fmt = "[%(asctime)s] %(message)s"
        log_level = INFO
    basicConfig(format=log_fmt, datefmt=date_fmt, level=log_level)


class AndroidPaths:
    """Helper to lookup Android SDK paths"""

    def __init__(
        self,
        sdk_root: Path | None = None,
        prefs_root: Path | None = None,
        emulator_home: Path | None = None,
        avd_home: Path | None = None,
    ) -> None:
        """Initialize an AndroidPaths object.

        Args:
            sdk_root: default ANDROID_SDK_ROOT value
            prefs_root: default ANDROID_PREFS_ROOT value
            emulator_home: default ANDROID_EMULATOR_HOME value
            avd_home: default ANDROID_AVD_HOME value
        """
        self._sdk_root = sdk_root
        self._prefs_root = prefs_root
        self._emulator_home = emulator_home
        self._avd_home = avd_home

    @property
    def sdk_root(self) -> Path:
        """Look up ANDROID_SDK_ROOT

        Args:
            None

        Returns:
            value of ANDROID_SDK_ROOT
        """
        if self._sdk_root is None:
            env_var = getenv("ANDROID_HOME")
            if env_var is not None:
                android_home = Path(env_var)
                if android_home.is_dir():
                    self._sdk_root = android_home
                    return android_home
            env_var = getenv("ANDROID_SDK_ROOT")
            if env_var is not None:
                self._sdk_root = Path(env_var)
            elif system() == "Windows":
                env_var = getenv("LOCALAPPDATA")
                assert env_var is not None
                self._sdk_root = Path(env_var) / "Android" / "sdk"
            elif system() == "Darwin":
                self._sdk_root = Path.home() / "Library" / "Android" / "sdk"
            else:
                self._sdk_root = Path.home() / "Android" / "Sdk"
        return self._sdk_root

    @property
    def prefs_root(self) -> Path:
        """Look up ANDROID_PREFS_ROOT.

        Args:
            None

        Returns:
            value of ANDROID_PREFS_ROOT
        """
        if self._prefs_root is None:
            env_var = getenv("ANDROID_PREFS_ROOT")
            if env_var is not None:
                self._prefs_root = Path(env_var)
            else:
                env_var = getenv("ANDROID_SDK_HOME")
                self._prefs_root = Path.home() if env_var is None else Path(env_var)
        return self._prefs_root

    @property
    def emulator_home(self) -> Path:
        """Look up ANDROID_EMULATOR_HOME

        Args:
            None

        Returns:
            value of ANDROID_EMULATOR_HOME
        """
        if self._emulator_home is None:
            env_var = getenv("ANDROID_EMULATOR_HOME")
            self._emulator_home = (
                self.prefs_root / ".android" if env_var is None else Path(env_var)
            )
        return self._emulator_home

    @property
    def avd_home(self) -> Path:
        """Look up ANDROID_AVD_HOME

        Args:
            None

        Returns:
            value of ANDROID_AVD_HOME
        """
        if self._avd_home is None:
            env_var = getenv("ANDROID_AVD_HOME")
            self._avd_home = (
                self.emulator_home / "avd" if env_var is None else Path(env_var)
            )
        return self._avd_home


PATHS = AndroidPaths(avd_home=WORKING_DIR / "avd")


def emulator_installed(sdk_root: Path | None = None) -> bool:
    """Check if the Android emulator and required SDK components are installed.

    Args:
        sdk_root: Android SDK root to check. Defaults to PATHS.sdk_root.

    Returns:
        True if the required components are installed otherwise False.
    """
    if sdk_root is None:
        sdk_root = PATHS.sdk_root
    required = (
        sdk_root / "emulator" / f"emulator{EXE_SUFFIX}",
        sdk_root / "emulator" / f"mksdcard{EXE_SUFFIX}",
        sdk_root / "platform-tools" / f"adb{EXE_SUFFIX}",
        sdk_root / "system-images" / SYS_IMG / "default" / "x86_64",
    )
    return all(entry.exists() for entry in required)


class AndroidSDKRepo:
    """Android SDK repository"""

    def __init__(self, url: str) -> None:
        """Create an AndroidSDKRepo object.

        Args:
            url: SDK repo URL.
        """
        parts = urlparse(url)
        self.url_base = f"{parts.scheme}://{parts.netloc}{parts.path.rsplit('/', 1)[0]}"
        xml_string = get_url(url).content
        LOG.info("Downloaded manifest: %s (%sB)", url, iec(len(xml_string)))
        self.root = fromstring(xml_string)
        # namespace prefixes declared by the manifest, used when writing package.xml
        self.namespaces = dict(MANIFEST_NS)
        for _, ns in iterparse(BytesIO(xml_string), events=("start-ns",)):
            if isinstance(ns, tuple):
                self.namespaces[ns[0]] = ns[1]
        if system() == "Linux":
            self.host = "linux"
        elif system() == "Windows":
            self.host = "windows"
        elif system() == "Darwin":
            self.host = "darwin"
        else:
            raise RuntimeError(f"Unknown platform: '{system()}'")

    @staticmethod
    def read_revision(element: Element) -> tuple[int, int, int]:
        """Look for revision in an SDK package element.

        Args:
            element: Package element to find revision for.

        Returns:
            Major, minor, micro
        """
        rev = element.find("revision")
        if rev is None:
            raise RuntimeError("Revision not found")
        value = rev.find("major")
        major = int(value.text) if value is not None and value.text is not None else 0
        value = rev.find("minor")
        minor = int(value.text) if value is not None and value.text is not None else 0
        value = rev.find("micro")
        micro = int(value.text) if value is not None and value.text is not None else 0
        return (major, minor, micro)

    def get_file(
        self, package_path: str, out_path: Path, extract_package_path: bool = True
    ) -> None:
        """Install an Android SDK package.

        Args:
            package_path: xref for package in SDK XML manifest.
            out_path: Local path to extract package to.
            extract_package_path: Extract under package name from `package_path`.

        Returns:
            None
        """
        for package in self.root.findall(
            f".//remotePackage[@path='{package_path}']/channelRef[@ref='channel-0']/.."
        ):
            url = package.find(
                f"./archives/archive/[host-os='{self.host}']/complete/url"
            )
            if url is not None:
                break
            # check for the same thing without host-os
            # can't do this purely in x-path
            archive = package.find("./archives/archive/complete/url/../..")
            if archive is not None and archive.find("./host-os") is None:
                url = archive.find("./complete/url")
                if url is not None:
                    break
        else:
            raise RuntimeError(f"Package {package_path} not found!")

        # figure out where to extract package to
        path_parts = package_path.split(";")
        intermediates = path_parts[:-1]
        manifest_path = Path(out_path, *path_parts) / "package.xml"
        if not extract_package_path:
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            # out_path doesn't change
        elif intermediates:
            out_path = Path(out_path, *intermediates)
            out_path.mkdir(parents=True, exist_ok=True)

        # check for an existing manifest
        if manifest_path.is_file():
            # compare the remote version with local
            remote_rev = self.read_revision(package)
            tree = parse(manifest_path)
            assert tree is not None
            rev_element = tree.find("localPackage")
            assert rev_element is not None
            local_rev = self.read_revision(rev_element)
            if remote_rev <= local_rev:
                fmt_rev = ".".join(
                    "" if ver is None else f"{ver:d}" for ver in local_rev
                ).strip(".")
                LOG.info(
                    "Installed %s revision %s is sufficiently new",
                    package_path,
                    fmt_rev,
                )
                return

        with TemporaryDirectory() as dl_dir:
            zip_tmp = Path(dl_dir) / "package.zip"
            download_url(f"{self.url_base}/{url.text}", zip_tmp)
            extract_zip(zip_tmp, str(out_path))

        # write manifest
        for prefix, uri in self.namespaces.items():
            register_namespace(prefix, uri)
        manifest = Element(f"{{{self.namespaces['common']}}}repository")
        license_ = package.find("uses-license")
        assert license_ is not None
        element = self.root.find(f"./license[@id='{license_.get('ref')}']")
        assert element is not None
        manifest.append(element)
        local_package = SubElement(manifest, "localPackage")
        local_package.set("path", package_path)
        local_package.set("obsolete", "false")
        for entry in ("type-details", "revision", "display-name"):
            element = package.find(entry)
            # this assertion was added maintain exact functionality and satisfy mypy
            assert element is not None
            local_package.append(element)
        local_package.append(license_)
        deps = package.find("dependencies")
        if deps is not None:
            local_package.append(deps)
        manifest_bytes = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            + tostring(manifest, encoding="UTF-8")
        )
        # etree doesn't support xmlns in attribute values, so insert them manually
        for prefix, uri in self.namespaces.items():
            if (
                f"xmlns:{prefix}=".encode() not in manifest_bytes
                and f'"{prefix}:'.encode() in manifest_bytes
            ):
                manifest_bytes = manifest_bytes.replace(
                    b"<common:repository ",
                    f'<common:repository xmlns:{prefix}="{uri}" '.encode(),
                    1,
                )
        manifest_path.write_bytes(manifest_bytes)


def _is_free(port: int) -> bool:
    with suppress(OSError), socket(AF_INET, SOCK_STREAM) as sock:
        sock.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)
        sock.settimeout(0.05)
        sock.bind(("localhost", port))
        sock.listen()
        return True
    return False


class AndroidEmulatorError(Exception):
    """Indicate that an error occurred during Android emulator operation."""


class AndroidEmulator:
    """Proxy for Android emulator subprocess."""

    DESC = "Android emulator"

    __slots__ = (
        "avd_name",
        "boot_timeout",
        "emu",
        "emulator_output",
        "env",
        "gpu_mode",
        "headless",
        "pid",
        "port",
        "snapshot",
        "target",
        "verbose",
        "xvfb",
    )

    def __init__(
        self,
        avd_name: str = "x86",
        port: int = 5554,
        snapshot: str = "never",
        env: dict[str, str] | None = None,
        headless: bool = False,
        xvfb: bool = False,
        target: str | None = None,
        verbose: bool = False,
        boot_timeout: int = 300,
        emulator_output: bool = False,
        gpu_mode: str | None = None,
    ) -> None:
        """Create an AndroidEmulator object.

        Args:
            avd_name: AVD machine definition name.
            port: ADB control port for emulator to use.
            snapshot: One of "never", "save", or "load". Determines snapshot
                      loading of emulator.
            env: Environment variables to pass to emulator subprocess.
            headless: Use -no-window to launch emulator.
            xvfb: Use Xvfb.
            target: The target name (from builds.json).
            verbose: Enable verbose logging.
            boot_timeout: Time to wait for Android to boot in the emulator.
            emulator_output: Display output from the emulator console.
            gpu_mode: GPU mode passed to the emulator (-gpu). If None, the
                      setting from the AVD is used.
        """
        self.avd_name = avd_name
        self.env = dict(env or {})
        self.port = port
        self.snapshot = Snapshot[snapshot.upper()]
        self.headless = headless
        self.target = target
        self.verbose = verbose
        self.boot_timeout = boot_timeout
        self.emulator_output = emulator_output
        self.gpu_mode = gpu_mode

        assert not headless or not xvfb, "Xvfb and headless are mutually exclusive"

        avd_dir = PATHS.avd_home / f"{self.avd_name}.avd"

        args = []
        args.append("-writable-system")
        args.append("-no-boot-anim")
        args.append("-no-metrics")
        args.append("-no-passive-gps")
        args.extend(("-selinux", "permissive"))
        # suppress warning dialog when running under nested virtualization
        args.append("-no-nested-warnings")

        if self.gpu_mode is not None:
            args.extend(("-gpu", self.gpu_mode))

        if self.headless:
            args.append("-no-window")

        if self.verbose:
            args.append("-verbose")

        if self.snapshot == Snapshot.NEVER:
            args.append("-no-snapshot")

        elif self.snapshot == Snapshot.SAVE:
            args.append("-no-snapshot-load")

        elif self.snapshot == Snapshot.LOAD:
            args.append("-no-snapshot-save")

            # replace sdcard with firstboot version if exists
            sdcard = avd_dir / SD_IMG
            sdcard_fb = avd_dir / SD_IMG_FIRSTBOOT
            if sdcard_fb.is_file():
                if sdcard.is_file():
                    sdcard.unlink()
                LOG.debug("preparing to load snapshot: %s -> %s", sdcard_fb, sdcard)
                copy(sdcard_fb, sdcard)

        args.extend(("-port", f"{self.port:d}"))
        args.append(f"@{self.avd_name}")

        if xvfb:
            try:
                self.xvfb: Xvfb | None = Xvfb(width=1080, height=1920, timeout=60)
            except NameError:
                LOG.error("Missing xvfbwrapper")
                raise
            self.xvfb.start()
        else:
            self.xvfb = None

        # make a copy before we modify the passed env dictionary
        env = dict(env or {})
        if system() == "Linux":
            if "DISPLAY" in environ:
                env["DISPLAY"] = getenv("DISPLAY", "")
            if "XAUTHORITY" in environ:
                env["XAUTHORITY"] = getenv("XAUTHORITY", "")
        env["ANDROID_AVD_HOME"] = str(PATHS.avd_home)

        # a prompt will block the emulator from launching if crash dump files exist
        # currently there does not seem to be away to disable this in automation
        for entry in (Path(gettempdir()) / "android-unknown").glob("emu-crash-*"):
            rmtree(entry, ignore_errors=True)

        LOG.debug("launching emulator (port=%d, snapshot=%s)", port, self.snapshot.name)
        emu = Popen(  # pylint: disable=consider-using-with
            [str(PATHS.sdk_root / "emulator" / f"emulator{EXE_SUFFIX}"), *args],
            env=env,
            stderr=None if emulator_output else DEVNULL,
            stdout=None if emulator_output else DEVNULL,
        )
        try:
            self.boot_wait(emu, port, boot_timeout)
        except:
            if emu.poll() is None:
                emu.terminate()
                try:
                    # this should not hang (but does)
                    emu.wait(60)
                except TimeoutExpired:
                    emu.kill()
                    with suppress(TimeoutExpired):
                        emu.wait(10)
            if self.xvfb is not None:
                try:
                    self.xvfb.stop()
                except TimeoutExpired:
                    if self.xvfb.proc:
                        self.xvfb.proc.kill()
            raise

        self.emu = emu
        self.pid = emu.pid

    @staticmethod
    def boot_wait(proc: Popen[bytes], port: int, timeout: int) -> None:
        """Wait for Android emulator instance to boot.

        Args:
            proc: Emulator process.
            port: ADB control port for emulator to use.
            timeout: Time to wait for Android to boot in the emulator.

        Return:
            None
        """
        assert timeout > 0
        serial = f"emulator-{port:d}"
        cmd = (
            str(PATHS.sdk_root / "platform-tools" / f"adb{EXE_SUFFIX}"),
            "-s",
            serial,
            "shell",
            "getprop",
            "sys.boot_completed",
        )
        # poll device until booted
        LOG.debug("waiting for '%s' to boot...", serial)
        deadline = perf_counter() + timeout
        while True:
            with suppress(TimeoutExpired):
                adb_result = run(
                    cmd,
                    capture_output=True,
                    check=False,
                    timeout=30,
                )
                if adb_result.returncode == 0 and adb_result.stdout.strip() == b"1":
                    LOG.debug("device '%s' booted", serial)
                    break
            if proc.poll() is not None:
                raise AndroidEmulatorError("Failed to launch emulator.")
            if perf_counter() >= deadline:
                raise AndroidEmulatorError("Emulator failed to boot in time.")
            sleep(1)

    def _shell(self, command: str, timeout: int = 30) -> str | None:
        """Run a shell command on the emulator.

        Args:
            command: Command to run.
            timeout: Time to wait for the command to complete.

        Returns:
            Output of the command or None if it failed.
        """
        cmd = (
            str(PATHS.sdk_root / "platform-tools" / f"adb{EXE_SUFFIX}"),
            "-s",
            f"emulator-{self.port:d}",
            "shell",
            command,
        )
        with suppress(TimeoutExpired):
            result = run(cmd, capture_output=True, check=False, timeout=timeout)
            if result.returncode == 0:
                return result.stdout.decode("utf-8", errors="replace")
        return None

    def system_version(self) -> str | None:
        """Look up the Android system version running on the emulator.

        Args:
            None

        Returns:
            Description of the Android version or None if it could not be found.
        """
        output = self._shell(
            "getprop ro.build.version.release;"
            " getprop ro.build.version.sdk;"
            " getprop ro.build.id"
        )
        values = output.split() if output else []
        if len(values) == 3:
            release, sdk, build_id = values
            return f"Android {release} (API {sdk}, build {build_id})"
        return None

    def cpu_count(self) -> int | None:
        """Look up the number of CPU cores available on the emulator.

        Args:
            None

        Returns:
            Number of CPU cores or None if it could not be found.
        """
        output = self._shell("nproc")
        if output and output.strip().isdigit():
            return int(output.strip())
        return None

    def memory_usage(self) -> tuple[int, int] | None:
        """Look up memory usage on the emulator.

        Args:
            None

        Returns:
            Used and total memory in bytes or None if it could not be found.
        """
        output = self._shell("cat /proc/meminfo")
        if not output:
            return None
        meminfo: dict[str, int] = {}
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                meminfo[parts[0].rstrip(":")] = int(parts[1]) * 1024
        if "MemTotal" not in meminfo or "MemAvailable" not in meminfo:
            return None
        total = meminfo["MemTotal"]
        return (total - meminfo["MemAvailable"], total)

    def disk_usage(self, path: str = "/data") -> tuple[int, int] | None:
        """Look up disk usage of a partition on the emulator.

        Args:
            path: Mount point to check.

        Returns:
            Used and total disk space in bytes or None if it could not be found.
        """
        output = self._shell(f"df -k {path}")
        lines = output.splitlines() if output else []
        # skip header on the first line
        fields = lines[1].split() if len(lines) > 1 else []
        if len(fields) >= 3 and fields[1].isdigit() and fields[2].isdigit():
            return (int(fields[2]) * 1024, int(fields[1]) * 1024)
        return None

    def relaunch(self) -> AndroidEmulator:
        """Create a new AndroidEmulator object created with the same parameters used to
        create this one.

        Args:
            None

        Return:
            AndroidEmulator: new AndroidEmulator instance.
        """
        return type(self)(
            avd_name=self.avd_name,
            port=self.port,
            snapshot=self.snapshot.name,
            env=self.env,
            headless=self.headless,
            xvfb=self.xvfb is not None,
            target=self.target,
            verbose=self.verbose,
            boot_timeout=self.boot_timeout,
            emulator_output=self.emulator_output,
            gpu_mode=self.gpu_mode,
        )

    @staticmethod
    def install() -> None:
        """Ensure the emulator and system-image are installed.

        Args:
            None

        Returns:
            None
        """
        LOG.info("Checking Android SDK for updates...")

        PATHS.sdk_root.mkdir(parents=True, exist_ok=True)

        sdk_repo = AndroidSDKRepo(REPO_URL)
        img_repo = AndroidSDKRepo(IMAGES_URL)

        # get latest emulator for linux
        sdk_repo.get_file("emulator", PATHS.sdk_root)

        # get latest Google APIs system image
        img_repo.get_file(f"system-images;{SYS_IMG};default;x86_64", PATHS.sdk_root)

        # get latest platform-tools for linux
        sdk_repo.get_file("platform-tools", PATHS.sdk_root)

        # required for: aapt
        sdk_repo.get_file(
            f"build-tools;{BUILD_TOOLS}", PATHS.sdk_root, extract_package_path=False
        )

        # this is a hack and without it for some reason the following error can happen:
        # PANIC: Cannot find AVD system path. Please define ANDROID_SDK_ROOT
        (PATHS.sdk_root / "platforms").mkdir(exist_ok=True)

    def cleanup(self) -> None:
        """Cleanup any process files on disk. Snapshot == "save" implies that the AVD
        is still required and it will not be removed.

        Args:
            None

        Returns:
            None
        """
        if self.xvfb is not None:
            self.xvfb.stop()
        if self.snapshot != Snapshot.SAVE:
            self.remove_avd(self.avd_name)
        else:
            LOG.debug("AVD not removed: snapshot == %s", self.snapshot.name)

    def terminate(self) -> None:
        """Terminate the emulator process.

        Args:
            None

        Returns:
            None
        """
        self.emu.terminate()

    def kill(self) -> None:
        """Kill the emulator process.

        Args:
            None

        Returns:
            None
        """
        self.emu.kill()

    def poll(self) -> int | None:
        """Poll emulator process for exit status.

        Args:
            None

        Returns:
            Exit status of emulator process (None if still running).
        """
        return self.emu.poll()

    def wait(self, timeout: float | None = None) -> int:
        """Wait for emulator process to exit.

        Args:
            timeout: If process does not exit within `timeout` seconds, raise
                     subprocess.TimeoutExpired.

        Returns:
            Exit status of emulator process.
        """
        return self.emu.wait(timeout=timeout)

    def save_snapshot(self) -> None:
        """Save emulator snapshot.

        Args:
            None

        Returns:
            None
        """
        assert self.poll() is not None
        assert self.snapshot == Snapshot.SAVE
        LOG.debug(
            "saving snapshot: %s -> %s",
            PATHS.avd_home / f"{self.avd_name}.avd" / SD_IMG,
            PATHS.avd_home / f"{self.avd_name}.avd" / SD_IMG_FIRSTBOOT,
        )
        copy(
            PATHS.avd_home / f"{self.avd_name}.avd" / SD_IMG,
            PATHS.avd_home / f"{self.avd_name}.avd" / SD_IMG_FIRSTBOOT,
        )

    def shutdown(self) -> None:
        """Close the emulator process. This methods exists for compatibility.

        Args:
            None

        Returns:
            None
        """
        # terminate is handled and the emulator attempts a clean shutdown
        self.terminate()

    @staticmethod
    def search_free_ports() -> int:
        """Search for a pair of adjacent free ports for use by the Android Emulator.
        The emulator uses two ports: one as a QEMU control channel (an even port), and
        the other for ADB (the following odd port).

        Args:
            None

        Returns:
            The lower (even) port of a pair of two unused ports.

        Raises:
            AndroidEmulatorError: No free pair of ports exists in the search range.
        """
        for port in range(EMULATOR_PORT_MIN, EMULATOR_PORT_MAX + 1, 2):
            if _is_free(port) and _is_free(port + 1):
                return port
        raise AndroidEmulatorError(
            f"no free emulator ports in range {EMULATOR_PORT_MIN}-{EMULATOR_PORT_MAX}"
        )

    @staticmethod
    def remove_avd(avd_name: str) -> None:
        """Remove an Android emulator machine definition (AVD). No error is raised if
        the AVD doesn't exist.

        Args:
            avd_name: Name of AVD to remove.

        Returns:
            None
        """
        avd_ini = PATHS.avd_home / f"{avd_name}.ini"
        if avd_ini.is_file():
            avd_ini.unlink()
        avd_dir = PATHS.avd_home / f"{avd_name}.avd"
        if avd_dir.is_dir():
            rmtree(avd_dir)

    @classmethod
    def create_avd(
        cls,
        avd_name: str,
        sdcard_size: int = 500,
        cpu_cores: int = 4,
        gpu_mode: str = DEFAULT_GPU_MODE,
    ) -> None:
        """Create an Android emulator machine definition (AVD).

        Args:
            avd_name: Name of AVD to create.
            sdcard_size: Size of SD card image to use, in megabytes.
            cpu_cores: Number of virtual CPU cores.
            gpu_mode: Emulator GPU mode (hw.gpu.mode).

        Returns:
            None
        """
        mksd_path = PATHS.sdk_root / "emulator" / f"mksdcard{EXE_SUFFIX}"
        assert mksd_path.is_file(), f"Missing {mksd_path}"

        # create an avd
        LOG.debug("creating AVD '%s'", avd_name)
        PATHS.avd_home.mkdir(parents=True, exist_ok=True)
        api_gapi = PATHS.sdk_root / "system-images" / SYS_IMG / "default"
        cls.remove_avd(avd_name)
        avd_ini = PATHS.avd_home / f"{avd_name}.ini"
        avd_dir = PATHS.avd_home / f"{avd_name}.avd"
        avd_dir.mkdir()

        with avd_ini.open("w") as ini:
            print("avd.ini.encoding=UTF-8", file=ini)
            print(f"path={avd_dir}", file=ini)
            print(f"path.rel=avd/{avd_name}.avd", file=ini)
            print(f"target={SYS_IMG}", file=ini)

        avd_cfg = avd_dir / "config.ini"
        assert not avd_cfg.is_file(), f"File exists '{avd_cfg}'"
        with avd_cfg.open("w") as cfg:
            print(f"AvdId={avd_name}", file=cfg)
            print("PlayStore.enabled=false", file=cfg)
            print("abi.type=x86_64", file=cfg)
            print(f"avd.ini.displayname={avd_name}", file=cfg)
            print("avd.ini.encoding=UTF-8", file=cfg)
            print("disk.dataPartition.size=5000M", file=cfg)
            print("fastboot.forceColdBoot=no", file=cfg)
            print("hw.accelerometer=no", file=cfg)
            print("hw.accelerometer_uncalibrated=no", file=cfg)
            print("hw.arc=false", file=cfg)
            print("hw.audioInput=yes", file=cfg)
            print("hw.battery=yes", file=cfg)
            print("hw.camera.back=emulated", file=cfg)
            print("hw.camera.front=emulated", file=cfg)
            print("hw.cpu.arch=x86_64", file=cfg)
            print(f"hw.cpu.ncore={cpu_cores:d}", file=cfg)
            print("hw.dPad=no", file=cfg)
            print("hw.device.hash2=MD5:524882cfa9f421413193056700a29392", file=cfg)
            print("hw.device.manufacturer=Google", file=cfg)
            print("hw.device.name=pixel", file=cfg)
            print("hw.gps=no", file=cfg)
            print("hw.gpu.enabled=yes", file=cfg)
            print(f"hw.gpu.mode={gpu_mode}", file=cfg)
            print("hw.gyroscope=no", file=cfg)
            print("hw.initialOrientation=Portrait", file=cfg)
            print("hw.keyboard=yes", file=cfg)
            print("hw.lcd.density=480", file=cfg)
            print("hw.lcd.height=1920", file=cfg)
            print("hw.lcd.width=1080", file=cfg)
            print("hw.mainKeys=no", file=cfg)
            print("hw.ramSize=6144", file=cfg)
            print("hw.sdCard=yes", file=cfg)
            print("hw.sensors.gyroscope_uncalibrated=no", file=cfg)
            print("hw.sensors.humidity=no", file=cfg)
            print("hw.sensors.light=no", file=cfg)
            print("hw.sensors.magnetic_field=no", file=cfg)
            print("hw.sensors.magnetic_field_uncalibrated=no", file=cfg)
            print("hw.sensors.orientation=no", file=cfg)
            print("hw.sensors.pressure=no", file=cfg)
            print("hw.sensors.proximity=no", file=cfg)
            print("hw.sensors.temperature=no", file=cfg)
            print("hw.trackBall=no", file=cfg)
            print(f"image.sysdir.1=system-images/{SYS_IMG}/default/x86_64/", file=cfg)
            print("runtime.network.latency=none", file=cfg)
            print("runtime.network.speed=full", file=cfg)
            print(f"sdcard.size={sdcard_size:d}M", file=cfg)
            print("showDeviceFrame=no", file=cfg)
            print("skin.dynamic=yes", file=cfg)
            print("skin.name=1080x1920", file=cfg)
            print("skin.path=_no_skin", file=cfg)
            print("skin.path.backup=_no_skin", file=cfg)
            print("tag.display=Default Android System Image", file=cfg)
            print("tag.id=default", file=cfg)
            print("vm.heapSize=256", file=cfg)

        if (api_gapi / "x86_64" / "userdata.img").exists():
            copy(api_gapi / "x86_64" / "userdata.img", avd_dir)

        sdcard = avd_dir / SD_IMG
        check_output([str(mksd_path), f"{sdcard_size:d}M", str(sdcard)])
        copy(sdcard, avd_dir / SD_IMG_FIRSTBOOT)


def main(argv: list[str] | None = None) -> None:
    """Create and run an AVD and delete it when shutdown.

    Args:
        argv: Override sys.argv (for testing).

    Returns:
        None
    """
    aparser = ArgumentParser(prog="Android emulator management tool")
    aparser.add_argument(
        "--verbose", "-v", action="store_true", help="Enable verbose logging"
    )
    aparser.add_argument(
        "--emulator-output", action="store_true", help="Display emulator console output"
    )
    aparser.add_argument(
        "--boot-timeout",
        "-t",
        default=300,
        type=int,
        help=(
            "Time to wait for Android to boot before retrying emulator launch "
            "(default: %(default)ss)"
        ),
    )
    aparser.add_argument(
        "--cores",
        default=4,
        type=int,
        help="Number of virtual CPU cores (default: %(default)s)",
    )
    aparser.add_argument(
        "--gpu",
        choices=GPU_MODES,
        default=DEFAULT_GPU_MODE,
        help="Emulator GPU mode (default: %(default)s)",
    )
    disp_group = aparser.add_mutually_exclusive_group()
    disp_group.add_argument(
        "--headless", action="store_true", help="Run emulator in headless mode"
    )
    if system() == "Linux":
        disp_group.add_argument(
            "--xvfb", action="store_true", help="Run emulator with Xvfb"
        )
    else:
        disp_group.set_defaults(xvfb=False)
    aparser.add_argument(
        "--skip-dl",
        "-s",
        action="store_true",
        help="Skip download/update the Android SDK and system image",
    )
    aparser.add_argument(
        "--no-launch",
        "-n",
        action="store_true",
        help="Skip creating/launching AVD",
    )
    args = aparser.parse_args(argv)

    if args.boot_timeout < 0:
        aparser.error("--boot-timeout must be positive")
    if args.cores < 1:
        aparser.error("--cores must be at least 1")

    init_logging(debug=args.verbose)

    if not args.skip_dl:
        try:
            AndroidEmulator.install()
        except KeyboardInterrupt:
            LOG.info("Aborting...")
            return

    if not args.no_launch:
        # Find a free port
        port = AndroidEmulator.search_free_ports()
        avd_name = f"x86.{getpid():d}.{port:d}"
        emu: AndroidEmulator | None = None
        try:
            # Create an AVD and boot it once
            AndroidEmulator.create_avd(
                avd_name, cpu_cores=args.cores, gpu_mode=args.gpu
            )
            LOG.info("Launching Android emulator...")
            # Boot the AVD
            emu = AndroidEmulator(
                port=port,
                avd_name=avd_name,
                verbose=args.verbose,
                boot_timeout=args.boot_timeout,
                headless=args.headless,
                xvfb=args.xvfb,
                emulator_output=args.emulator_output,
                gpu_mode=args.gpu,
            )
            LOG.info("Android emulator is running as 'emulator-%d'", port)
            version = emu.system_version()
            if version is not None:
                LOG.info("System version: %s", version)
            cores = emu.cpu_count()
            if cores is not None:
                LOG.info("CPU cores: %d", cores)
            memory = emu.memory_usage()
            if memory is not None:
                LOG.info("Memory: %sB used of %sB", iec(memory[0]), iec(memory[1]))
            disk = emu.disk_usage()
            if disk is not None:
                LOG.info("Disk (/data): %sB used of %sB", iec(disk[0]), iec(disk[1]))
            emu.wait()
        except KeyboardInterrupt:
            LOG.info("Aborting...")
        finally:
            if emu is not None:
                exit_code = emu.poll()
                if exit_code is None:
                    LOG.info("Initiating emulator shutdown...")
                    emu.terminate()
                else:
                    LOG.info("Emulator terminated (%d)", exit_code)
                try:
                    emu.wait(timeout=60)
                except TimeoutExpired:
                    LOG.warning("Emulator did not exit, killing it...")
                    emu.kill()
                    try:
                        emu.wait(timeout=10)
                    except TimeoutExpired:
                        LOG.error("Failed to kill emulator (pid: %d)", emu.pid)
                finally:
                    emu.cleanup()
            AndroidEmulator.remove_avd(avd_name)
            LOG.info("Done.")


if __name__ == "__main__":
    main()
