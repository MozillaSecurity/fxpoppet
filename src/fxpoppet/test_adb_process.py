# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
# pylint: disable=protected-access
from pathlib import Path, PurePosixPath
from shutil import rmtree
from subprocess import CalledProcessError

from ffpuppet.exceptions import BrowserTerminatedError
from pytest import mark, raises

from .adb_process import ADBLaunchError, ADBProcess, Reason
from .adb_session import ADBSession, ADBSessionError
from .adb_wrapper import ADBResult


def test_adb_process_basic(mocker):
    """test ADBProcess() basic features"""
    test_pkg = "org.test.preinstalled"
    fake_session = mocker.Mock(spec_set=ADBSession)
    with ADBProcess(test_pkg, fake_session) as proc:
        assert isinstance(proc._session, ADBSession)
        assert proc._package == test_pkg
        assert proc.logs is None
        assert proc.profile is None
        assert proc.reason == Reason.CLOSED
        assert proc.launches == 0
        assert not proc.is_running()
        assert not proc.is_healthy()
        assert proc.wait(timeout=0)
        assert proc._pid is None
        proc.close()
        assert not proc.logs


@mark.parametrize(
    "process_exists, result",
    [
        # process is running
        ((True, True), True),
        # process is not running
        ((False, False), False),
    ],
)
def test_adb_process_is_running(mocker, process_exists, result):
    """test ADBProcess.is_running()"""
    test_pkg = "org.test.preinstalled"
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.process_exists.side_effect = process_exists
    fake_session.collect_logs.return_value = ""
    with ADBProcess(test_pkg, fake_session) as proc:
        proc._pid = 123456
        proc.reason = None
        assert proc.is_running() == result
        assert fake_session.process_exists.call_count == 1


def test_adb_process_close(mocker):
    """test ADBProcess.close()"""
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.listdir.return_value = [PurePosixPath("fake.dmp")]
    fake_session.collect_logs.return_value = "log output..."
    fake_session.open_files.return_value = ()
    with ADBProcess("org.test.app", fake_session) as proc:
        # pretend we launched
        proc.reason = None
        proc.profile = PurePosixPath("on_device_profile")
        proc.close()
        assert proc.reason == Reason.ALERT
        assert proc.profile is None
        assert proc.logs is not None
        fake_session.device.shell.assert_any_call(
            ("rm", "-f", "/data/local/tmp/asan.options.gecko")
        )


def test_adb_process_is_healthy_asan(mocker):
    """test ADBProcess.is_healthy() with ASan reports"""
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = {1234}
    fake_session.collect_logs.return_value = ""
    fake_session.process_exists.return_value = True
    with ADBProcess("org.test.app", fake_session) as proc:
        proc._pid = 1234
        proc.reason = None
        assert not proc.is_healthy()
        fake_session.sanitizer_report_pids.return_value = set()
        assert proc.is_healthy()


@mark.parametrize(
    "process_exists, sleeps",
    [
        # reporting process already exited
        ((False, False), 0),
        # reporting process exits while writing the report
        ((True, False, False), 1),
        # reporting process never exits (timeout)
        ((True,) * 10, 1),
    ],
)
def test_adb_process_close_asan(mocker, process_exists, sleeps):
    """test ADBProcess.close() with only ASan reports"""
    fake_sleep = mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
    mocker.patch("fxpoppet.adb_process.time", autospec=True, side_effect=(0, 0, 11))
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = {1234}
    fake_session.collect_logs.return_value = "log output..."
    fake_session.listdir.return_value = ()
    fake_session.process_exists.side_effect = process_exists
    with ADBProcess("org.test.app", fake_session) as proc:
        # pretend we launched
        proc._pid = 1337
        proc.reason = None
        proc.profile = PurePosixPath("on_device_profile")
        proc.close()
        assert proc.reason == Reason.ALERT
        fake_session.process_exists.assert_any_call(1234)
        assert fake_sleep.call_count == sleeps
        fake_session.device.shell.assert_any_call(("am", "force-stop", "org.test.app"))


def test_adb_process_close_ubsan(mocker, monkeypatch):
    """test ADBProcess.close() with a UBSan report in logcat"""
    # ensure host environment does not affect the test (no symbolization)
    monkeypatch.delenv("LLVM_SYMBOLIZER_PATH", raising=False)
    monkeypatch.delenv("ASAN_SYMBOLIZER_PATH", raising=False)
    mocker.patch("fxpoppet.adb_process.which", autospec=True, return_value=None)
    fake_session = mocker.Mock(spec_set=ADBSession)
    # report PID is the logcat PID column of the wrap.sh relay (not the TID)
    fake_session.sanitizer_report_pids.return_value = {4321}
    fake_session.collect_logs.return_value = (
        "12-24 12:10:15.900  4321  4330 I wrap.sh : noise before the report\n"
        "12-24 12:10:16.000  4321  4330 I wrap.sh : ../../../widget/android/"
        "nsAppShell.cpp:455:26: runtime error: index 4 out of bounds for type"
        " 'int[4]'\n"
        "12-24 12:10:16.001  4321  4330 I wrap.sh :     #0 0x72dde0d3da68  "
        "(/data/app/~~X==/pkg-Y==/lib/x86_64/libxul.so+0x13527a68)\n"
        # different thread, should not be included in log_asan.txt
        "12-24 12:10:16.002  4321  4331 E wrap.sh : other thread\n"
        "12-24 12:10:16.003  4321  4330 I wrap.sh : SUMMARY: "
        "UndefinedBehaviorSanitizer: undefined-behavior"
        " ../../../widget/android/nsAppShell.cpp:455:26\n"
        "12-24 12:10:16.004  4321  4330 I wrap.sh : wrap.sh terminated by signal 6\n"
    )
    fake_session.listdir.return_value = ()
    fake_session.process_exists.return_value = False
    with ADBProcess("org.test.app", fake_session) as proc:
        # pretend we launched
        proc._pid = 1337
        proc.reason = None
        proc.close()
        assert proc.reason == Reason.ALERT
        assert proc.logs is not None
        assert (proc.logs / "log_asan.txt").read_text() == (
            "../../../widget/android/nsAppShell.cpp:455:26: runtime error: index 4"
            " out of bounds for type 'int[4]'\n"
            "    #0 0x72dde0d3da68  (/data/app/~~X==/pkg-Y==/lib/x86_64/libxul.so"
            "+0x13527a68)\n"
            "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior"
            " ../../../widget/android/nsAppShell.cpp:455:26\n"
            "wrap.sh terminated by signal 6\n"
        )


def test_adb_process_missing_package(mocker):
    """test creating device with unknown package"""
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.is_installed.return_value = False
    with raises(ADBSessionError, match=r"Package 'org.test.unknown' is not installed"):
        ADBProcess("org.test.unknown", fake_session)


def test_adb_process_unsupported_app(mocker):
    """test ADBProcess.launch() unsupported app"""
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.collect_logs.return_value = ""
    with (
        ADBProcess("org.some.app", fake_session) as proc,
        raises(ADBLaunchError, match=r"Unsupported package 'org.some.app'"),
    ):
        proc.launch("fake.url")


def test_adb_process_failed_bootstrap(mocker):
    """test ADBProcess.launch() failed bootstrap setup"""
    mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True)
    mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.collect_logs.return_value = ""
    fake_session.listdir.return_value = ()
    fake_session.get_pid.return_value = ()
    fake_session.reverse.return_value = False
    with (
        ADBProcess("org.mozilla.fenix", fake_session) as proc,
        raises(ADBLaunchError, match="Could not reverse port"),
    ):
        proc.launch("fake.url")


def test_adb_process_package_already_running(mocker):
    """test ADBProcess.launch() package is running (bad state)"""
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.device.call.return_value = (1, "")
    fake_session.collect_logs.return_value = ""
    fake_session.listdir.return_value = ()
    fake_session.process_exists.return_value = False
    with ADBProcess("org.mozilla.fenix", fake_session) as proc:
        with raises(ADBLaunchError, match=r"'org.mozilla.fenix' is already running"):
            proc.launch("fake.url")
        assert not proc.is_running()
        proc.cleanup()
        assert proc.logs is None


@mark.parametrize(
    "env",
    [
        # no env
        None,
        # with environment variables
        {"test1": "1", "test2": "2"},
    ],
)
def test_adb_process_launch(mocker, env):
    """test ADBProcess.launch(), ADBProcess.is_running() and ADBProcess.is_healthy()"""
    mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
    mocker.patch("fxpoppet.adb_process.time", side_effect=range(100))
    fake_bs = mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True).create
    fake_bs.return_value.location = "http://localhost"
    fake_bs.return_value.port.return_value = 1234
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.device.shell.return_value = ADBResult(0, "Status: ok")
    fake_session.collect_logs.return_value = ""
    fake_session.get_pid.side_effect = ((), (1337,))
    fake_session.listdir.return_value = ()
    with ADBProcess("org.mozilla.geckoview_example", fake_session) as proc:
        assert not proc.is_running()
        assert not proc.is_healthy()
        assert proc.launches == 0
        assert proc.launch("fake.url", env_mod=env, prefs_js=None)
        assert proc.is_running()
        assert proc.is_healthy()
        assert not proc.wait(timeout=3)
        assert proc.launches == 1
        assert proc.reason is None
        proc.close()
        assert proc._pid is None
        assert proc.logs
    assert fake_bs.return_value.wait.call_count == 1
    assert fake_bs.return_value.close.call_count == 1


def test_adb_process_launch_multiple_pids(mocker):
    """test ADBProcess.launch() with multiple processes found"""
    mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
    mocker.patch("fxpoppet.adb_process.time", side_effect=range(100))
    fake_bs = mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True).create
    fake_bs.return_value.location = "http://localhost"
    fake_bs.return_value.port.return_value = 1234
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.device.shell.return_value = ADBResult(0, "Status: ok")
    fake_session.collect_logs.return_value = ""
    fake_session.get_pid.side_effect = ((), (1337, 1338))
    fake_session.listdir.return_value = ()
    with (
        ADBProcess("org.mozilla.geckoview_example", fake_session) as proc,
        raises(ADBLaunchError, match="Multiple processes found"),
    ):
        proc.launch("fake.url", prefs_js=None)


def test_adb_process_launch_process_launch_failure(mocker):
    """test ADBProcess.launch() process launch failure"""
    mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
    mocker.patch("fxpoppet.adb_process.time", side_effect=range(100))
    fake_bs = mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True).create
    fake_bs.return_value.location = "http://localhost"
    fake_bs.return_value.port.return_value = 1234
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.device.shell.side_effect = (
        ADBResult(0, ""),
        ADBResult(1, ""),
        ADBResult(0, ""),
        ADBResult(0, ""),
        ADBResult(0, ""),
        ADBResult(0, ""),
    )
    fake_session.collect_logs.return_value = ""
    fake_session.get_pid.return_value = ()
    fake_session.listdir.return_value = ()
    with (
        ADBProcess("org.mozilla.geckoview_example", fake_session) as proc,
        raises(ADBLaunchError, match=r"Could not launch"),
    ):
        proc.launch("fake.url")
    assert fake_bs.return_value.wait.call_count == 0
    assert fake_bs.return_value.close.call_count == 1


def test_adb_process_launch_failure_during_boot(mocker):
    """test ADBProcess.launch() failure during boot"""
    mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
    mocker.patch("fxpoppet.adb_process.time", side_effect=range(100))
    fake_bs = mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True).create
    fake_bs.return_value.location = "http://localhost"
    fake_bs.return_value.port.return_value = 1234
    fake_bs.return_value.wait.side_effect = BrowserTerminatedError("launch failure")
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.device.shell.return_value = ADBResult(0, "Status: ok")
    fake_session.collect_logs.return_value = ""
    fake_session.get_pid.side_effect = ((), (1234,))
    fake_session.listdir.return_value = ()
    with (
        ADBProcess("org.mozilla.geckoview_example", fake_session) as proc,
        raises(ADBLaunchError, match="launch failure"),
    ):
        proc.launch("fake.url")
    assert fake_bs.return_value.close.call_count == 1


def test_adb_process_launch_upload_prefs_failure(mocker):
    """test ADBProcess.launch() upload prefs failure"""
    mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
    mocker.patch("fxpoppet.adb_process.time", side_effect=range(100))
    fake_bs = mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True).create
    fake_bs.return_value.location = "http://localhost"
    fake_bs.return_value.port.return_value = 1234
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.device.shell.return_value = ADBResult(0, "")
    fake_session.push.return_value = False
    fake_session.collect_logs.return_value = ""
    fake_session.get_pid.return_value = ()
    fake_session.listdir.return_value = ()
    with (
        ADBProcess("org.mozilla.geckoview_example", fake_session) as proc,
        raises(ADBLaunchError, match=r"Could not upload '.+-geckoview-config\.yaml'"),
    ):
        proc.launch("fake.url")
    assert fake_bs.return_value.wait.call_count == 0
    assert fake_bs.return_value.close.call_count == 1


def test_adb_process_wait_on_files(mocker):
    """test ADBProcess.wait_on_files()"""
    fake_bs = mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True).create
    fake_bs.return_value.location = "http://localhost"
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.sanitizer_report_pids.return_value = set()
    fake_session.device.shell.return_value = ADBResult(0, "Status: ok")
    fake_session.collect_logs.return_value = ""
    fake_session.get_pid.side_effect = ((), (1337,))
    fake_session.open_files.return_value = ((1, "some_file"),)
    fake_session.listdir.return_value = ()
    fake_session.realpath.side_effect = str.strip
    with ADBProcess("org.mozilla.geckoview_example", fake_session) as proc:
        proc.wait_on_files(["not_running"])
        assert proc.launch("fake.url")
        assert proc.wait_on_files([])
        mocker.patch("fxpoppet.adb_process.sleep", autospec=True)
        mocker.patch("fxpoppet.adb_process.time", side_effect=(1, 1, 2))
        fake_session.open_files.return_value = (
            (1, "some_file"),
            (1, "/existing/file.txt"),
        )
        assert not proc.wait_on_files(
            ["/existing/file.txt"], poll_rate=0.1, timeout=0.3
        )
        proc.close()


def test_adb_process_find_crashreports(mocker):
    """test ADBProcess.find_crashreports()"""
    mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True)
    fake_session = mocker.Mock(spec_set=ADBSession)
    with ADBProcess("org.some.app", fake_session) as proc:
        proc.profile = PurePosixPath("profile_path")
        # no log or minidump files
        fake_session.listdir.return_value = []
        assert not any(proc.find_crashreports())
        # contains minidump file
        fake_session.listdir.side_effect = (
            [PurePosixPath("somefile.txt"), PurePosixPath("test.dmp")],
        )
        assert any(x.name == "test.dmp" for x in proc.find_crashreports())
        # contains missing path
        fake_session.listdir.side_effect = (FileNotFoundError("test"),)
        assert not any(proc.find_crashreports())


def test_adb_process_save_logs(mocker, tmp_path):
    """test ADBProcess.save_logs()"""
    mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True)
    fake_session = mocker.Mock(spec_set=ADBSession)
    log_path = tmp_path / "src"
    log_path.mkdir()
    (log_path / "nested").mkdir()
    fake_log = log_path / "fake.txt"
    fake_log.touch()
    dmp_path = tmp_path / "dst"
    with ADBProcess("org.some.app", fake_session) as proc:
        # without proc.logs set
        proc.save_logs(dmp_path)
        # with proc.logs set
        proc.logs = log_path
        proc.save_logs(dmp_path)
    assert any(dmp_path.glob("fake.txt"))


def test_adb_process_process_logs(mocker, tmp_path):
    """test ADBProcess._process_logs()"""
    mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True)
    mocker.patch("fxpoppet.adb_process.getenv", autospec=True, return_value="1")
    log_tmp = tmp_path / "log_tmp"
    mocker.patch(
        "fxpoppet.adb_process.mkdtemp",
        autospec=True,
        return_value=str(log_tmp),
    )

    def _fake_pull(src, _dst):
        (log_tmp / "unprocessed" / src.name).touch()

    fake_mdp = mocker.patch("fxpoppet.adb_process.MinidumpParser", autospec=True)
    fake_mdp.dmp_files.return_value = [log_tmp / "log.dmp"]
    fake_mdp.return_value.__enter__.return_value.create_log.return_value = (
        log_tmp / "unprocessed" / "log.dmp"
    )
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.collect_logs.return_value = "fake logcat data"
    fake_session.pull.side_effect = _fake_pull
    profile = tmp_path / "profile"
    profile.mkdir()
    with ADBProcess("org.some.app", fake_session) as proc:
        proc.profile = profile
        log_tmp.mkdir()
        # no extra logs
        proc._process_logs([])
        assert proc.logs is not None
        assert (proc.logs / "log_logcat.txt").is_file()
        # reset log dir
        rmtree(proc.logs)
        proc.logs = None
        log_tmp.mkdir()
        assert fake_mdp.call_count == 0
        assert fake_session.pull.call_count == 0
        # other logs available
        proc._process_logs([Path("log.dmp"), Path("asan_log.txt")])
        assert proc.logs.is_dir()
        assert (proc.logs / "log_logcat.txt").is_file()
        # dmp is copied but name is incorrect because if the need to patch
        assert (proc.logs / "log.dmp").is_file()
        assert fake_mdp.call_count == 1
        assert fake_session.pull.call_count == 2
        assert fake_mdp.return_value.__enter__.return_value.create_log.call_count == 1


def test_adb_process_process_logs_symbolize_error(mocker, tmp_path):
    """test ADBProcess._process_logs() ignores OSError from _symbolize_asan_log()"""
    mocker.patch("fxpoppet.adb_process.Bootstrapper", autospec=True)
    log_tmp = tmp_path / "log_tmp"
    log_tmp.mkdir()
    mocker.patch(
        "fxpoppet.adb_process.mkdtemp",
        autospec=True,
        return_value=str(log_tmp),
    )

    def _fake_split(logs, _package):
        (logs / "log_asan.txt").write_text("asan log")

    mocker.patch(
        "fxpoppet.adb_process.ADBProcess._split_logcat", side_effect=_fake_split
    )
    fake_sym = mocker.patch(
        "fxpoppet.adb_process.ADBProcess._symbolize_asan_log",
        side_effect=OSError("fake error"),
    )
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.collect_logs.return_value = "logcat"
    profile = tmp_path / "profile"
    profile.mkdir()
    with ADBProcess("org.some.app", fake_session) as proc:
        proc.profile = profile
        proc._process_logs([])
        assert fake_sym.call_count == 1
        assert (proc.logs / "log_logcat.txt").is_file()


def test_adb_process_split_logcat(tmp_path):
    """test ADBProcess._split_logcat()"""
    log_path = tmp_path / "logs"
    log_path.mkdir()
    # missing log_logcat.txt
    ADBProcess._split_logcat(log_path, "fake.package")
    assert not any(log_path.iterdir())
    # with log_logcat.txt
    (tmp_path / "logs" / "log_logcat.txt").write_text(
        "07-27 12:10:15.414  80  80 W art     :"
        " Unexpected CPU variant for X86 using defaults: x86\n"
        "07-27 12:10:15.430  90  90 I GeckoApplication:"
        " zerdatime 3349725 - application start\n"
        "07-27 12:10:15.442  90  44 I GeckoThread: preparing to run Gecko\n"
        "07-27 12:10:15.442  90  44 E GeckoLibLoad: Load sqlite start\n"
        "07-27 12:10:15.496  81  81 I GRALLOC-DRM: foo\n"
        "07-27 12:10:15.505  90  43 I GeckoDump: test, line1\n"
        "07-27 12:10:15.505  90  43 E GeckoApp: test, line2\n"
        "07-27 12:10:15.520  82  49 I EGL-DRI2: found extension DRI_Core version 1\n"
        "07-27 12:10:15.521  82  49 I OpenGLRenderer: Initialized EGL, version 1.4\n"
        "07-27 12:10:15.528  90  44 E GeckoLibLoad: Load sqlite done\n"
        "07-27 12:10:15.529  80  80 W art     : Suspending all threads took: 8.966ms\n"
        "07-27 12:10:15.533  90  44 E GeckoLibLoad: Load nss done\n"
        "07-27 12:39:27.188  39  39 W Fake  : asdf\n"
        "07-27 12:39:27.239  17  14 I InputReader:"
        " Reconfiguring input devices.  changes=0x00000010\n"
        "07-27 12:39:27.440  78  78 E android.os.Debug:"
        " failed to load memtrack module: 90\n"
        "07-27 12:39:27.441  78  78 I Radio-JNI: register_android_hardware_Radio DONE\n"
        "07-27 12:39:27.442 18461 18481 F MOZ_CRASH: Hit MOZ_CRASH(test) at gpp.rs:17\n"
        "07-27 12:39:27.443  90  90 I eckoThrea: potentially missed\n"
    )
    ADBProcess._split_logcat(log_path, "fake.package")
    assert any(log_path.iterdir())
    assert (tmp_path / "logs" / "log_stdout.txt").read_text().rstrip() == "test, line1"
    stderr_lines = (tmp_path / "logs" / "log_stderr.txt").read_text().splitlines()
    assert "test, line2" in stderr_lines
    assert "test, line1" not in stderr_lines
    assert len(stderr_lines) == 8


def test_adb_process_split_logcat_single_letter_words(tmp_path):
    """test ADBProcess._split_logcat() with standalone A/D/E/I/V/W in messages"""
    log_path = tmp_path / "logs"
    log_path.mkdir()
    (log_path / "log_logcat.txt").write_text(
        "07-27 12:10:15.442  90  44 E GeckoConsole: I think A value W is lost\n"
        "07-27 12:10:15.443  90  44 D GeckoConsole: E V I D A W\n"
        "07-27 12:10:15.505  90  43 I GeckoDump: A, D, E, I, V, W\n"
        "07-27 12:39:27.442  90  90 F MOZ_Assert:"
        " Assertion failure: false (Type A mismatch), at foo.cpp:12\n"
        "07-27 12:39:27.444  90  90 F GeckoConsole: value is A\n"
    )
    ADBProcess._split_logcat(log_path, "fake.package")
    stderr_lines = (log_path / "log_stderr.txt").read_text().splitlines()
    assert stderr_lines == [
        "I think A value W is lost",
        "E V I D A W",
        "Assertion failure: false (Type A mismatch), at foo.cpp:12",
        "value is A",
    ]
    assert (log_path / "log_stdout.txt").read_text() == "A, D, E, I, V, W\n"


def test_adb_process_split_logcat_asan(tmp_path):
    """test ADBProcess._split_logcat() ASan log extraction"""
    log_path = tmp_path / "logs"
    log_path.mkdir()
    (log_path / "log_logcat.txt").write_text(
        # noise from the ASan thread before the crash is skipped
        "07-27 12:10:15.100  90  92 E GeckoConsole: noise A before crash\n"
        "07-27 12:10:16.000  90  92 E GeckoConsole:"
        " AddressSanitizer: heap-buffer-overflow\n"
        "07-27 12:10:16.001  90  92 E GeckoConsole: I think A value W is lost\n"
        # different thread, should not be included in log_asan.txt
        "07-27 12:10:16.002  90  93 E GeckoConsole: other thread A\n"
        "07-27 12:10:16.003  90  92 E GeckoConsole: #0 0x1234 in D foo\n"
    )
    ADBProcess._split_logcat(log_path, "fake.package")
    assert (log_path / "log_asan.txt").read_text() == (
        "AddressSanitizer: heap-buffer-overflow\n"
        "I think A value W is lost\n"
        "#0 0x1234 in D foo\n"
    )


def test_adb_process_split_logcat_ubsan(tmp_path):
    """test ADBProcess._split_logcat() UBSan log extraction"""
    log_path = tmp_path / "logs"
    log_path.mkdir()
    (log_path / "log_logcat.txt").write_text(
        # noise from the UBSan thread before the report is skipped
        "12-24 12:10:15.900  4321  4330 I wrap.sh : noise before the report\n"
        "12-24 12:10:16.000  4321  4330 I wrap.sh : ../../../widget/android/"
        "nsAppShell.cpp:455:26: runtime error: index 4 out of bounds for type"
        " 'int[4]'\n"
        "12-24 12:10:16.001  4321  4330 I wrap.sh :     #0 0x72dde0d3da68  "
        "(/data/app/~~X==/pkg-Y==/lib/x86_64/libxul.so+0x13527a68)\n"
        # different thread (message contains the report TID), should not be included
        "12-24 12:10:16.002  4321  4331 E wrap.sh : other thread 4330\n"
        # later report from a different thread, first report wins
        "12-24 12:10:16.005  4321  4331 I wrap.sh : ../../other.cpp:9:9: runtime error:"
        " second report\n"
    )
    ADBProcess._split_logcat(log_path, "fake.package")
    assert (log_path / "log_asan.txt").read_text() == (
        "../../../widget/android/nsAppShell.cpp:455:26: runtime error: index 4 out of"
        " bounds for type 'int[4]'\n"
        "    #0 0x72dde0d3da68  (/data/app/~~X==/pkg-Y==/lib/x86_64/libxul.so"
        "+0x13527a68)\n"
    )


def test_adb_process_split_logcat_asan_and_ubsan(tmp_path):
    """test ADBProcess._split_logcat() prefers the ASan report over UBSan"""
    log_path = tmp_path / "logs"
    log_path.mkdir()
    (log_path / "log_logcat.txt").write_text(
        "12-24 12:10:15.000  4321  4330 I wrap.sh : ../../x.cpp:1:2: runtime error: A\n"
        "07-27 12:10:16.000  90  92 E GeckoConsole:"
        " AddressSanitizer: heap-buffer-overflow\n"
        "07-27 12:10:16.001  90  92 E GeckoConsole: #0 0x1234 in D foo\n"
    )
    ADBProcess._split_logcat(log_path, "fake.package")
    assert (log_path / "log_asan.txt").read_text() == (
        "AddressSanitizer: heap-buffer-overflow\n#0 0x1234 in D foo\n"
    )


def test_adb_process_symbolize_asan_log(mocker, monkeypatch, tmp_path):
    """test ADBProcess._symbolize_asan_log()"""
    # ensure host environment does not affect the test
    monkeypatch.delenv("LLVM_SYMBOLIZER_PATH", raising=False)
    monkeypatch.delenv("ASAN_SYMBOLIZER_PATH", raising=False)
    mocker.patch(
        "fxpoppet.adb_process.which",
        autospec=True,
        return_value="/usr/bin/llvm-symbolizer",
    )
    fake_run = mocker.patch("fxpoppet.adb_process.run", autospec=True)
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.pull.return_value = True
    log = tmp_path / "log_asan.txt"
    log_data = (
        "    #0 0x7f0001 in func1 (/data/app/~~X==/pkg-Y==/lib/x86_64/libxul.so+0x1)\n"
        "    #1 0x7f0002 in func2 (/apex/com.android.art/lib64/libart.so+0x2)\n"
        "    #2 0x7f0003 in func3 (/data/../../etc/passwd+0x3)\n"
        "    #3 0x7f0004 in func4 file.cc:10\n"
        "    #4 0x7f0005  (/data/app/~~X==/pkg-Y==/lib/x86_64/libc.so+0x5)\n"
    )
    with ADBProcess("org.some.app", fake_session) as proc:
        # symbolize succeeds
        log.write_text(log_data)
        fake_run.side_effect = lambda *_args, stdout, **_kwargs: stdout.write(
            b"symbolized\n"
        )
        proc._symbolize_asan_log(log)
        # only the valid absolute paths are pulled
        assert fake_session.pull.call_count == 3
        pulled = {call.args[0] for call in fake_session.pull.call_args_list}
        assert pulled == {
            PurePosixPath("/data/app/~~X==/pkg-Y==/lib/x86_64/libxul.so"),
            PurePosixPath("/apex/com.android.art/lib64/libart.so"),
            PurePosixPath("/data/app/~~X==/pkg-Y==/lib/x86_64/libc.so"),
        }
        assert fake_run.call_count == 1
        assert "-s" in fake_run.call_args.args[0]
        assert log.read_text() == "symbolized\n"
        # symbolize fails, log is left unchanged
        fake_session.reset_mock()
        log.write_text(log_data)
        fake_run.side_effect = CalledProcessError(1, "asan_symbolize")
        proc._symbolize_asan_log(log)
        assert log.read_text() == log_data
        # no binaries pulled, asan_symbolize is not run and log is left unchanged
        fake_session.reset_mock()
        fake_run.reset_mock()
        fake_session.pull.return_value = False
        log.write_text(log_data)
        proc._symbolize_asan_log(log)
        assert fake_run.call_count == 0
        assert log.read_text() == log_data


@mark.parametrize(
    "env, found, warn",
    [
        # llvm-symbolizer not found
        ({}, None, True),
        # found on PATH
        ({}, "/usr/bin/llvm-symbolizer", False),
        # set via environment
        ({"LLVM_SYMBOLIZER_PATH": "/opt/llvm-symbolizer"}, None, False),
        ({"ASAN_SYMBOLIZER_PATH": "/opt/llvm-symbolizer"}, None, False),
    ],
)
def test_adb_process_symbolize_asan_log_no_symbolizer(
    mocker, monkeypatch, caplog, tmp_path, env, found, warn
):
    """test ADBProcess._symbolize_asan_log() warns when llvm-symbolizer is missing"""
    monkeypatch.delenv("LLVM_SYMBOLIZER_PATH", raising=False)
    monkeypatch.delenv("ASAN_SYMBOLIZER_PATH", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    mocker.patch("fxpoppet.adb_process.which", autospec=True, return_value=found)
    fake_run = mocker.patch("fxpoppet.adb_process.run", autospec=True)
    log = tmp_path / "log_asan.txt"
    log.write_text("    #0 0x7f0001 in func1 (/data/app/libxul.so+0x1)\n")
    fake_session = mocker.Mock(spec_set=ADBSession)
    fake_session.pull.return_value = True
    with ADBProcess("org.some.app", fake_session) as proc:
        proc._symbolize_asan_log(log)
    assert ("llvm-symbolizer not found" in caplog.text) == warn
    # symbolizing is skipped when llvm-symbolizer is missing
    assert fake_run.call_count == (0 if warn else 1)


@mark.parametrize(
    "input_data, result",
    [
        ("", {}),
        ("//comment\n", {}),
        ('junk\n#user_pref("a.b", 0);\n', {}),
        ('user_pref("a.b.c", false);\n', {"a.b.c": False}),
        ("user_pref('a.b.c', 0);", {"a.b.c": 0}),
        ("user_pref(\"a.b.c\", 'test');", {"a.b.c": "test"}),
        ('user_pref("a.b.c", "test");', {"a.b.c": "test"}),
        ('user_pref("a.b", 1);\nuser_pref("a.c", true);', {"a.b": 1, "a.c": True}),
        ('user_pref("a.b", 1);\n#\nuser_pref("a.c", 1);', {"a.b": 1, "a.c": 1}),
        ("user_pref('a.b.c', '1,2,3,');", {"a.b.c": "1,2,3,"}),
        (
            '\n\nuser_pref("a.b", "1");\n//foo\n\nuser_pref("c.d", "2");\n\n',
            {"a.b": "1", "c.d": "2"},
        ),
        # empty value
        ('user_pref("a.b", "");\n', {"a.b": ""}),
        # invalid value
        ('user_pref("a.b.c", asd);\n', None),
        # unbalanced quotes
        ('user_pref("a, "b");\n', None),
        # unbalanced quotes
        ('user_pref("a", "b);\n', None),
        # missing value
        ('user_pref("a", );\n', None),
        # empty pref name
        ('user_pref("", 0);\n', None),
        # missing pref name
        ("user_pref(, 0);\n", None),
        # unquoted pref name
        ("user_pref(test, 0);\n", None),
    ],
)
def test_adb_process_prefs_to_dict(tmp_path, input_data, result):
    """test ADBProcess.prefs_to_dict()"""
    prefs_js = tmp_path / "prefs.js"
    prefs_js.write_text(input_data)
    assert ADBProcess.prefs_to_dict(prefs_js) == result


def test_adb_process_cpu_usage(mocker):
    """test ADBProcess.cpu_usage()"""
    fake_session = mocker.Mock(spec_set=ADBSession)
    package = "org.test.app"

    # no output
    fake_session.device.shell.return_value = ADBResult(1, "")
    with ADBProcess(package, fake_session) as proc:
        assert not any(proc.cpu_usage())

    # no entries
    fake_session.device.shell.return_value = ADBResult(0, "368  0.0 zygote64\n")
    with ADBProcess(package, fake_session) as proc:
        assert not any(proc.cpu_usage())

    # entries (unordered)
    top_output = (
        "368  0.0 zygote64\n"
        " 1042  0.0 webview_zygote\n"
        "11068  3.5 top -b -n 1 -m 20 -q -o PID,%CPU,CMDLINE\n"
        "  571  3.5 system_server\n"
        f"10004  0.0 {package}:tab26\n"
        f"10003  2.1 {package}:gpu\n"
        f"10002  4.1 {package}:crashhelper\n"
        f"10001  54.3 {package}\n"
        "  476  0.0 media.swcodec oid.media.swcodec/bin/mediaswcodec\n"
        "  469  0.0 media.metrics diametrics\n"
        "  468  0.0 media.extractor aextractor\n"
    )
    fake_session.device.shell.return_value = ADBResult(0, top_output)
    with ADBProcess(package, fake_session) as proc:
        usage = tuple(proc.cpu_usage())
        assert len(usage) == 4
        for pid, cpu in usage:
            if pid == 10001:
                assert cpu == 54.3
            elif pid == 10002:
                assert cpu == 4.1
            elif pid == 10003:
                assert cpu == 2.1
            elif pid == 10004:
                assert cpu == 0
            else:
                raise AssertionError("top output parsing failed")


# TODO: check config yaml output
# def test_adb_process_06(mocker, tmp_path):
#    """test ADBProcess.launch() check *-geckoview-config.yaml"""
