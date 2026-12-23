# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
from subprocess import TimeoutExpired

from pytest import mark, raises

from fxpoppet.emulator.android import (
    EMULATOR_PORT_MAX,
    EMULATOR_PORT_MIN,
    EXE_SUFFIX,
    AndroidEmulator,
    AndroidEmulatorError,
    emulator_installed,
    main,
)


def _busy_ports_is_free(busy):
    """Build a fake _is_free() where the given ports are in use."""
    return lambda port: port not in busy


@mark.parametrize(
    "busy, expected",
    [
        # all ports are free
        (set(), 5554),
        # the emulator control port is in use
        ({5554}, 5556),
        # the ADB port of the first pair is in use
        ({5555}, 5556),
        # both ports of the first pair are in use
        ({5554, 5555}, 5556),
        # first free pair is found after several busy pairs
        (set(range(5554, 5600)), 5600),
        # only the last pair in the range is free (5682 console, 5683 ADB)
        (set(range(5554, 5682)), 5682),
    ],
)
def test_search_free_ports(mocker, busy, expected):
    """test AndroidEmulator.search_free_ports() finds the first free even port pair"""
    mocker.patch(
        "fxpoppet.emulator.android._is_free", side_effect=_busy_ports_is_free(busy)
    )
    port = AndroidEmulator.search_free_ports()
    assert port == expected
    assert port % 2 == 0
    assert EMULATOR_PORT_MIN <= port <= EMULATOR_PORT_MAX


def test_search_free_ports_none_free(mocker):
    """test AndroidEmulator.search_free_ports() raises when no pair is free"""
    mocker.patch("fxpoppet.emulator.android._is_free", return_value=False)
    with raises(AndroidEmulatorError, match="no free emulator ports in range"):
        AndroidEmulator.search_free_ports()


@mark.parametrize(
    "wait_effect, kills",
    [
        # emulator exits after terminate()
        ((KeyboardInterrupt, 0), 0),
        # emulator does not exit after terminate() and is killed
        ((KeyboardInterrupt, TimeoutExpired("emu", 60), -9), 1),
        # emulator does not exit after kill()
        (
            (KeyboardInterrupt, TimeoutExpired("emu", 60), TimeoutExpired("emu", 10)),
            1,
        ),
    ],
)
def test_emulator_main_shutdown(mocker, wait_effect, kills):
    """test emulator main() shutdown handling"""
    emu_cls = mocker.patch("fxpoppet.emulator.android.AndroidEmulator", autospec=True)
    emu_cls.search_free_ports.return_value = 5554
    mocker.patch("fxpoppet.emulator.android.getpid", return_value=4321)
    emu = emu_cls.return_value
    emu.pid = 1234
    emu.system_version.return_value = None
    emu.cpu_count.return_value = None
    emu.memory_usage.return_value = None
    emu.disk_usage.return_value = None
    emu.poll.return_value = None
    emu.wait.side_effect = wait_effect
    main(["--skip-dl"])
    assert emu.terminate.call_count == 1
    assert emu.kill.call_count == kills
    assert emu.wait.call_count == len(wait_effect)
    # the AVD is only removed once the emulator has been stopped
    assert emu.cleanup.call_count == 1
    assert emu_cls.create_avd.call_args[0][0] == "x86.4321.5554"
    emu_cls.remove_avd.assert_called_once_with("x86.4321.5554")


@mark.parametrize("use_default", [False, True])
def test_emulator_installed(mocker, tmp_path, use_default):
    """test emulator_installed()"""
    if use_default:
        # check the default SDK root (PATHS.sdk_root)
        paths = mocker.patch("fxpoppet.emulator.android.PATHS", autospec=True)
        paths.sdk_root = tmp_path
        sdk_root = None
    else:
        sdk_root = tmp_path
    assert not emulator_installed(sdk_root)
    (tmp_path / "emulator").mkdir()
    (tmp_path / "emulator" / f"emulator{EXE_SUFFIX}").touch()
    (tmp_path / "emulator" / f"mksdcard{EXE_SUFFIX}").touch()
    (tmp_path / "platform-tools").mkdir()
    (tmp_path / "platform-tools" / f"adb{EXE_SUFFIX}").touch()
    assert not emulator_installed(sdk_root)
    mocker.patch("fxpoppet.emulator.android.SYS_IMG", "android-test")
    (tmp_path / "system-images" / "android-test" / "default" / "x86_64").mkdir(
        parents=True
    )
    assert emulator_installed(sdk_root)


def _mock_emulator_paths(mocker, tmp_path):
    """Point PATHS and temp dirs at tmp_path so no real SDK or AVD dirs are used."""
    paths = mocker.patch("fxpoppet.emulator.android.PATHS", autospec=True)
    paths.sdk_root = tmp_path / "sdk"
    paths.avd_home = tmp_path / "avd"
    mocker.patch(
        "fxpoppet.emulator.android.gettempdir", return_value=str(tmp_path / "tmp")
    )
    return paths


def _mock_emulator_launch(mocker, tmp_path):
    """Mock the emulator subprocess and boot wait, returning the Popen mock."""
    _mock_emulator_paths(mocker, tmp_path)
    mocker.patch.object(AndroidEmulator, "boot_wait")
    return mocker.patch("fxpoppet.emulator.android.Popen")


@mark.parametrize(
    "kwargs, expected",
    [
        # default GPU mode
        ({}, "swiftshader"),
        # explicit GPU mode
        ({"gpu_mode": "host"}, "host"),
    ],
)
def test_create_avd_gpu_mode(mocker, tmp_path, kwargs, expected):
    """test AndroidEmulator.create_avd() writes hw.gpu.mode"""
    paths = _mock_emulator_paths(mocker, tmp_path)
    (paths.sdk_root / "emulator").mkdir(parents=True)
    (paths.sdk_root / "emulator" / f"mksdcard{EXE_SUFFIX}").touch()
    mocker.patch("fxpoppet.emulator.android.check_output")
    mocker.patch("fxpoppet.emulator.android.copy")
    AndroidEmulator.create_avd("test-avd", **kwargs)
    cfg = (paths.avd_home / "test-avd.avd" / "config.ini").read_text().splitlines()
    assert f"hw.gpu.mode={expected}" in cfg


@mark.parametrize("gpu_mode", [None, "host", "swiftshader"])
def test_emulator_launch_gpu_args(mocker, tmp_path, gpu_mode):
    """test AndroidEmulator launch args include -gpu only when gpu_mode is set"""
    popen = _mock_emulator_launch(mocker, tmp_path)
    AndroidEmulator(gpu_mode=gpu_mode)
    args = popen.call_args[0][0]
    if gpu_mode is None:
        assert "-gpu" not in args
    else:
        assert args[args.index("-gpu") + 1] == gpu_mode


@mark.parametrize("gpu_mode", [None, "host"])
def test_emulator_relaunch_gpu_mode(mocker, tmp_path, gpu_mode):
    """test AndroidEmulator.relaunch() preserves gpu_mode"""
    _mock_emulator_launch(mocker, tmp_path)
    emu = AndroidEmulator(gpu_mode=gpu_mode)
    assert emu.relaunch().gpu_mode == gpu_mode


@mark.parametrize(
    "argv, expected",
    [
        # default GPU mode is passed to both create_avd() and the emulator
        (["--skip-dl"], "swiftshader"),
        # explicit GPU mode is passed through
        (["--skip-dl", "--gpu", "host"], "host"),
    ],
)
def test_emulator_main_gpu_mode(mocker, argv, expected):
    """test emulator main() passes the GPU mode to create_avd() and AndroidEmulator"""
    emu_cls = mocker.patch("fxpoppet.emulator.android.AndroidEmulator", autospec=True)
    emu_cls.search_free_ports.return_value = 5554
    mocker.patch("fxpoppet.emulator.android.getpid", return_value=4321)
    emu = emu_cls.return_value
    emu.system_version.return_value = None
    emu.cpu_count.return_value = None
    emu.memory_usage.return_value = None
    emu.disk_usage.return_value = None
    emu.poll.return_value = None
    emu.wait.side_effect = (KeyboardInterrupt, 0)
    main(argv)
    assert emu_cls.create_avd.call_args.kwargs["gpu_mode"] == expected
    assert emu_cls.call_args.kwargs["gpu_mode"] == expected
