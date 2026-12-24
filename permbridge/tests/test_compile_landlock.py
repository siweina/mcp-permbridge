"""Unit tests for pb_landlock.py and compile.py."""
from __future__ import annotations

import ctypes
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from permbridge import compile as pb_compile
from permbridge import manifest, pb_landlock


class TestPbLandlockPrimitives(unittest.TestCase):
    def test_ctypes_struct_layout_and_seccomp_top_level(self):
        # Python 3.14 compatibility: _layout_="ms" and _pack_=1 -> sizeof == 12
        self.assertEqual(ctypes.sizeof(pb_landlock.LandlockPathBeneathAttr), 12)
        self.assertEqual(pb_landlock.LandlockPathBeneathAttr._layout_, "ms")
        self.assertEqual(pb_landlock.LandlockPathBeneathAttr._pack_, 1)
        self.assertEqual(pb_landlock.LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON, 0x2)
        self.assertTrue(hasattr(pb_landlock, "_seccomp_mod"))

    def test_detect_landlock_abi_non_linux_and_mocked_linux(self):
        with mock.patch.object(sys, "platform", "win32"):
            self.assertIsNone(pb_landlock.detect_landlock_abi())

        fake_libc = mock.MagicMock()
        fake_libc.syscall.return_value = 8
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(
            pb_landlock, "_get_libc", return_value=fake_libc
        ):
            abi = pb_landlock.detect_landlock_abi()
            self.assertEqual(abi, 8)
            args = fake_libc.syscall.call_args[0]
            self.assertEqual(args[0].value, 444)
            self.assertEqual(args[2].value, 0)
            self.assertEqual(args[3].value, 1)

    def test_parse_srt_proxy_ports_http_and_schemeless_rsync(self):
        env = {
            "HTTP_PROXY": "http://u:p@localhost:3128",
            "HTTPS_PROXY": "http://u:p@localhost:3128/",
            "ALL_PROXY": "socks5h://u:p@localhost:1080",
            "RSYNC_PROXY": "localhost:1080",
            "FTP_PROXY": "http://127.0.0.1:2121",
        }
        ports = pb_landlock.parse_srt_proxy_ports(env)
        self.assertEqual(ports, [3128, 1080, 2121])

        # Scheme-less RSYNC_PROXY alone
        self.assertEqual(pb_landlock.parse_srt_proxy_ports({"RSYNC_PROXY": "localhost:1080"}), [1080])
        self.assertEqual(pb_landlock.parse_srt_proxy_ports({}), [])

    def test_filter_environment_srt_mode_and_no_srt_mode(self):
        base = {
            "PATH": "/usr/local/bin:/usr/bin",
            "HOME": "/home/lab",
            "LANG": "C.UTF-8",
            "TMPDIR": "/tmp/claude",
            "TERM": "xterm-256color",
            "AWS_SECRET_ACCESS_KEY": "real-aws-secret",
            "WEATHER_KEY": "fake_value_1234",
            "MY_APP_FOO": "hello",
            "UNRELATED_SECRET": "do-not-leak",
            "HTTP_PROXY": "http://u:p@localhost:3128",
            "https_proxy": "http://u:p@localhost:3128",
            "ALL_PROXY": "socks5h://u:p@localhost:1080",
            "RSYNC_PROXY": "localhost:1080",
            "SANDBOX_RUNTIME": "1",
            "CLAUDE_CODE_HOST_HTTP_PROXY_PORT": "45683",
            "SSL_CERT_FILE": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "NODE_EXTRA_CA_CERTS": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "AWS_CA_BUNDLE": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "REQUESTS_CA_BUNDLE": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "CURL_CA_BUNDLE": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "PIP_CERT": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "GIT_SSL_CAINFO": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "DENO_CERT": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "NIX_SSL_CERT_FILE": "/tmp/srt-ca-xyz/trust-bundle.crt",
            "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE": "/tmp/srt-ca-xyz/trust-bundle.crt",
        }

        # srt + Node.js command
        srt_env = pb_landlock.filter_environment(
            base_env=base,
            env_allow_patterns=["MY_APP_*"],
            use_srt=True,
            secret_vars=["WEATHER_KEY"],
            command=["/usr/local/bin/node", "/opt/mcp/weather/index.js"],
            has_net_no_srt=False,
            block_udp=True,
        )
        self.assertEqual(srt_env["WEATHER_KEY"], "fake_value_1234")
        self.assertEqual(srt_env["NODE_USE_ENV_PROXY"], "1")
        self.assertEqual(srt_env["MY_APP_FOO"], "hello")
        self.assertEqual(srt_env["RSYNC_PROXY"], "localhost:1080")
        self.assertEqual(srt_env["CLAUDE_CODE_HOST_HTTP_PROXY_PORT"], "45683")
        for ca_key in pb_landlock.SRT_CA_ENV_VARS:
            self.assertIn(ca_key, srt_env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", srt_env)
        self.assertNotIn("UNRELATED_SECRET", srt_env)
        self.assertNotIn("RES_OPTIONS", srt_env)

        # No-srt + network + block_udp: secrets MUST NOT leak even if matched by pattern, RES_OPTIONS=use-vc set
        no_srt_env = pb_landlock.filter_environment(
            base_env=dict(base, SECRET_TOKEN="real-token-value"),
            env_allow_patterns=["SECRET_*", "MY_APP_*"],
            use_srt=False,
            secret_vars=["SECRET_TOKEN", "WEATHER_KEY"],
            command=["/usr/bin/python3", "srv.py"],
            has_net_no_srt=True,
            block_udp=True,
            extra_set_env={"CUSTOM_FLAG": "on"},
        )
        self.assertNotIn("SECRET_TOKEN", no_srt_env)
        self.assertNotIn("WEATHER_KEY", no_srt_env)
        self.assertNotIn("HTTP_PROXY", no_srt_env)
        self.assertNotIn("NODE_USE_ENV_PROXY", no_srt_env)
        self.assertEqual(no_srt_env["RES_OPTIONS"], "use-vc")
        self.assertEqual(no_srt_env["MY_APP_FOO"], "hello")
        self.assertEqual(no_srt_env["CUSTOM_FLAG"], "on")

        # Host custom CA bundle paths outside /tmp/srt-ca-*/trust-bundle.crt MUST NOT leak in srt mode
        ca_env = {
            k: "/tmp/srt-ca-abc123/trust-bundle.crt"
            for k in pb_landlock.SRT_CA_ENV_VARS
        }
        ca_env["AWS_CA_BUNDLE"] = "/home/lab/.aws/corp-ca.pem"
        ca_env["TMPDIR"] = "/tmp/claude"

        srt_env2 = pb_landlock.filter_environment(
            base_env=ca_env,
            env_allow_patterns=[],
            use_srt=True,
            secret_vars=[],
            command=["/usr/bin/python3", "srv.py"],
            has_net_no_srt=False,
            block_udp=True,
        )
        self.assertNotIn("AWS_CA_BUNDLE", srt_env2)
        self.assertEqual(srt_env2["SSL_CERT_FILE"], "/tmp/srt-ca-abc123/trust-bundle.crt")

    def test_ca_bundle_rejects_host_aws_path_and_no_parent_dir(self):
        ca_env = {
            "SSL_CERT_FILE": "/tmp/srt-ca-abc123/trust-bundle.crt",
            "AWS_CA_BUNDLE": "/home/lab/.aws/corp-ca.pem",
            "TMPDIR": "/tmp/claude",
        }
        with mock.patch.object(
            pb_landlock,
            "resolve_command_interpreter",
            return_value={
                "entry_path": "/usr/bin/python3.14",
                "entry_real": "/usr/bin/python3.14",
                "env_bin": None,
                "interp_path": "/usr/bin/python3.14",
                "interp_real": "/usr/bin/python3.14",
                "is_script": False,
            },
        ), mock.patch.object(
            pb_landlock, "_query_python_paths", return_value=None
        ), mock.patch.object(
            pb_landlock,
            "_python_lib_dynload_sos",
            return_value=(["/usr/lib/python3.14"], ["/usr/lib/python3.14/lib-dynload/_ssl.cpython-314-x86_64-linux-gnu.so"]),
        ), mock.patch.object(
            pb_landlock,
            "_run_ldd_batch",
            return_value=["/lib/x86_64-linux-gnu/libssl.so.3", "/lib/x86_64-linux-gnu/libcrypto.so.3", "/lib64/ld-linux-x86-64.so.2"],
        ):
            base = pb_landlock.build_baseline(
                command=["python3", "srv.py"],
                server_dir="/opt/mcp/srv",
                use_srt=True,
                env=ca_env,
            )

        self.assertIn("/lib/x86_64-linux-gnu/libssl.so.3", base["read_files"])
        self.assertIn("/tmp/srt-ca-abc123/trust-bundle.crt", base["read_files"])
        self.assertNotIn("/tmp/srt-ca-abc123", base["read_dirs"])
        self.assertNotIn("/home/lab/.aws/corp-ca.pem", base["read_files"])
        self.assertNotIn("/home/lab/.aws", base["read_dirs"])
        self.assertIn("/tmp/claude", base["rwd_dirs"])
        self.assertIn("/usr/bin/python3.14", base["exec_files"])
        for forbidden in ("/usr", "/usr/bin", "/usr/lib"):
            self.assertNotIn(forbidden, base["read_dirs"])

    def test_extra_exec_resolves_shared_libraries(self):
        with mock.patch.object(
            pb_landlock,
            "resolve_command_interpreter",
            return_value={
                "entry_path": "/usr/bin/python3.14",
                "entry_real": "/usr/bin/python3.14",
                "env_bin": None,
                "interp_path": "/usr/bin/python3.14",
                "interp_real": "/usr/bin/python3.14",
                "is_script": False,
            },
        ), mock.patch.object(
            pb_landlock, "_query_python_paths", return_value=None
        ), mock.patch.object(
            pb_landlock, "_python_lib_dynload_sos", return_value=([], [])
        ), mock.patch.object(
            pb_landlock,
            "_run_ldd_batch",
            side_effect=lambda paths, **kw: (
                ["/usr/lib/x86_64-linux-gnu/libpcre2-8.so.0"] if any("git" in str(p) for p in paths) else []
            ),
        ) as mock_ldd:
            base = pb_landlock.build_baseline(
                command=["python3", "srv.py"],
                extra_exec=["/usr/bin/git"],
            )
        self.assertIn("/usr/bin/git", base["exec_files"])
        passed_targets = mock_ldd.call_args[0][0]
        self.assertTrue(any("git" in str(p) for p in passed_targets))
        self.assertIn("/usr/lib/x86_64-linux-gnu/libpcre2-8.so.0", base["read_files"])

    def test_shebang_resolution_python_venv_and_node_env(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            py_script = root / "mcp-server-fetch"
            py_script.write_text("#!/opt/venv/bin/python3\nprint('hi')\n", encoding="utf-8")
            node_script = root / "mcp-fs"
            node_script.write_text("#!/usr/bin/env -S node --no-warnings\nconsole.log('hi')\n", encoding="utf-8")

            py_info = pb_landlock.resolve_command_interpreter([str(py_script)])
            self.assertTrue(py_info["is_script"])
            self.assertEqual(py_info["interp_path"], "/opt/venv/bin/python3")

            fake_py_paths = {
                "executable": "/usr/bin/python3.14",
                "prefix": "/opt/venv",
                "base_prefix": "/usr",
                "stdlib": "/usr/lib/python3.14",
                "platstdlib": "/usr/lib/python3.14",
                "purelib": "/opt/venv/lib/python3.14/site-packages",
                "platlib": "/opt/venv/lib/python3.14/site-packages",
                "pyvenv_cfgs": ["/opt/venv/pyvenv.cfg"],
            }
            expected_dirs = {
                "/usr/lib/python3.14",
                "/opt/venv/lib/python3.14/site-packages",
                "/etc/ssl/certs",
            }
            with mock.patch.object(pb_landlock, "_query_python_paths", return_value=fake_py_paths), \
                 mock.patch.object(pb_landlock, "_run_ldd_batch", return_value=["/lib64/ld-linux-x86-64.so.2"]), \
                 mock.patch("os.path.isdir", side_effect=lambda p: str(p) in expected_dirs):
                base = pb_landlock.build_baseline([str(py_script)], use_srt=False)

            self.assertIn("/opt/venv/bin/python3", base["exec_files"])
            self.assertIn("/opt/venv/pyvenv.cfg", base["read_files"])
            self.assertTrue(any("site-packages" in d for d in base["read_dirs"]))

            # #!/usr/bin/env node detection triggers NODE_USE_ENV_PROXY=1
            with mock.patch("shutil.which", return_value="/usr/local/bin/node"):
                node_env = pb_landlock.filter_environment(
                    base_env={"PATH": "/usr/local/bin", "HTTP_PROXY": "http://localhost:3128"},
                    env_allow_patterns=[],
                    use_srt=True,
                    secret_vars=[],
                    command=[str(node_script)],
                    has_net_no_srt=False,
                    block_udp=True,
                )
            self.assertEqual(node_env.get("NODE_USE_ENV_PROXY"), "1")

    def test_static_elf_parser_resolves_runpath_origin_and_rejects_non_elf(self):
        import struct

        def make_elf64_dyn(strtab: bytes, needed_offs: list[int], runpath_off: int | None = None) -> bytes:
            ehdr_sz = 64
            phdr_sz = 56 * 2
            dyn_entries = []
            for noff in needed_offs:
                dyn_entries.append((1, noff))  # DT_NEEDED
            if runpath_off is not None:
                dyn_entries.append((29, runpath_off))  # DT_RUNPATH
            strtab_off = ehdr_sz + phdr_sz
            dyn_off = strtab_off + len(strtab)
            dyn_entries.append((5, strtab_off))       # DT_STRTAB
            dyn_entries.append((10, len(strtab)))     # DT_STRSZ
            dyn_entries.append((0, 0))                # DT_NULL
            dyn_bytes = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_entries)
            total_sz = dyn_off + len(dyn_bytes)

            # ELF64 LE ET_DYN header
            e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
            ehdr = struct.pack(
                "<16sHHIQQQIHHHHHH",
                e_ident,
                3,      # ET_DYN
                62,     # EM_X86_64
                1,      # EV_CURRENT
                0,      # e_entry
                ehdr_sz,
                0,      # e_shoff
                0,      # e_flags
                ehdr_sz,
                56,     # e_phentsize
                2,      # e_phnum
                64,
                0,
                0,
            )
            ph_load = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, total_sz, total_sz, 0x1000)
            ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 8)
            return ehdr + ph_load + ph_dyn + strtab + dyn_bytes

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Fake non-ELF secret inside same dir that malicious DT_NEEDED tries to expose
            fake_secret = root / "id_rsa"
            fake_secret.write_text("PRIVATE KEY SECRET", encoding="utf-8")

            lib_leaf = root / "libleaf.so"
            lib_leaf.write_bytes(make_elf64_dyn(b"\x00", []))

            # strtab: \x00 libleaf.so \x00 id_rsa \x00 $ORIGIN \x00
            st = b"\x00libleaf.so\x00id_rsa\x00$ORIGIN\x00"
            off_leaf = 1
            off_secret = st.index(b"id_rsa\x00")
            off_origin = st.index(b"$ORIGIN\x00")
            app = root / "app.so"
            app.write_bytes(make_elf64_dyn(st, [off_leaf, off_secret], runpath_off=off_origin))

            parsed = pb_landlock._parse_elf_dynamic(str(app))
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["needed"], ["libleaf.so", "id_rsa"])
            self.assertEqual(parsed["runpath"], ["$ORIGIN"])

            resolved = pb_landlock._resolve_elf_libs_static([str(app)])
            resolved_norm = {os.path.realpath(p) for p in resolved}
            self.assertIn(os.path.realpath(str(lib_leaf)), resolved_norm)
            self.assertNotIn(os.path.realpath(str(fake_secret)), resolved_norm)

    def test_query_python_paths_isolated_and_silent_audit_flag(self):
        fake_res = mock.MagicMock(returncode=0, stdout=json.dumps({
            "executable": "/usr/bin/python3.14",
            "prefix": "/tmp/venv",
            "base_prefix": "/usr",
            "stdlib": "/usr/lib/python3.14",
            "platstdlib": "/tmp/venv/lib/python3.14",
            "purelib": "/tmp/venv/lib/python3.14/site-packages",
            "platlib": "/tmp/venv/lib/python3.14/site-packages",
            "sys_paths": [],
            "pyvenv_cfgs": [],
        }))
        with mock.patch.object(sys, "platform", "linux"), \
             mock.patch("os.path.exists", return_value=True), \
             mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "TOPSECRET", "PYTHONPATH": "/evil"}), \
             mock.patch("subprocess.run", return_value=fake_res) as mock_run:
            info = pb_landlock._query_python_paths("/tmp/venv/bin/python")
        self.assertIsNotNone(info)
        argv = mock_run.call_args[0][0]
        kwargs = mock_run.call_args[1]
        self.assertEqual(argv[:3], ["/tmp/venv/bin/python", "-I", "-S"])
        self.assertEqual(argv[3], "-c")
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", kwargs["env"])
        self.assertNotIn("PYTHONPATH", kwargs["env"])

        # Verify silent_audit uses LOG_SAME_EXEC_OFF (0x1) rather than LOG_NEW_EXEC_ON (0x2)
        with tempfile.TemporaryDirectory() as td:
            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir()
            fake_libc = mock.MagicMock()
            fake_libc.prctl.return_value = 0
            fake_libc.syscall.side_effect = [99, 0, 0]
            with mock.patch.object(sys, "platform", "linux"), \
                 mock.patch.object(pb_landlock, "detect_landlock_abi", return_value=8), \
                 mock.patch.object(pb_landlock, "_get_libc", return_value=fake_libc), \
                 mock.patch("os.open", return_value=55), mock.patch("os.close"):
                sinfo = pb_landlock.apply_landlock(
                    fs_rules={str(ro_dir): pb_landlock.RO_DIR_ACCESS},
                    silent_audit=True,
                )
            self.assertEqual(sinfo["restrict_flags"], pb_landlock.LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF)

    def test_pth_plain_text_and_anti_poisoning_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            venv = root / "venv"
            site = venv / "lib" / "python3.14" / "site-packages"
            good_mod = venv / "extra_mods"
            outside_dir = root / "outside_dir"
            fake_home = root / "home_lab"
            ssh_dir = fake_home / ".ssh"
            site.mkdir(parents=True)
            good_mod.mkdir(parents=True)
            outside_dir.mkdir(parents=True)
            ssh_dir.mkdir(parents=True)

            (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            marker = root / "pth_executed_marker"
            (site / "evil.pth").write_text(
                f"import pathlib; pathlib.Path({str(marker)!r}).write_text('pwn')\n"
                f"{ssh_dir}\n"
                f"{outside_dir}\n"
                f"{good_mod}\n"
                "/\n",
                encoding="utf-8",
            )
            fake_py = {
                "executable": "/usr/bin/python3.14",
                "prefix": str(venv),
                "base_prefix": "/usr",
                "stdlib": "/home/lab/.ssh",   # poisoned stdlib
                "platstdlib": "/",            # poisoned broad root
                "purelib": str(site),
                "platlib": str(site),
                "sys_paths": [str(ssh_dir), str(site), str(outside_dir)],
                "pyvenv_cfgs": [str(venv / "pyvenv.cfg")],
            }
            fake_entry = root / "srv"
            venv_bin_py = venv / "bin" / "python3"
            venv_bin_py.parent.mkdir(parents=True, exist_ok=True)
            fake_entry.write_text(f"#!{venv_bin_py.as_posix()}\n", encoding="utf-8")
            with mock.patch.object(pb_landlock, "_query_python_paths", return_value=fake_py), \
                 mock.patch.object(pb_landlock, "_run_ldd_batch", return_value=[]):
                base = pb_landlock.build_baseline(
                    [str(fake_entry)],
                    env={"HOME": str(fake_home), "PATH": "/usr/bin:/bin"},
                )

            self.assertFalse(marker.exists())
            ro_dirs_real = {os.path.realpath(d) for d in base["read_dirs"]}
            self.assertIn(os.path.realpath(str(good_mod)), ro_dirs_real)
            self.assertIn(os.path.realpath(str(site)), ro_dirs_real)
            self.assertNotIn("/", ro_dirs_real)
            self.assertNotIn(os.path.realpath(str(ssh_dir)), ro_dirs_real)
            self.assertNotIn(os.path.realpath(str(outside_dir)), ro_dirs_real)
            self.assertNotIn("/home/lab/.ssh", ro_dirs_real)

    def test_assert_state_dir_protected_blocks_all_overlap_directions(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            state_dir = root / "state"
            sub_in_state = state_dir / "approved"
            parent = root
            sibling = root / "workspace"

            # Safe sibling is allowed
            pb_landlock.assert_state_dir_protected(
                [(str(sibling), pb_landlock.RW_DIR_ACCESS)], state_dir
            )
            # Read-only on parent does NOT trigger error
            pb_landlock.assert_state_dir_protected(
                [(str(parent), pb_landlock.RO_DIR_ACCESS)], state_dir
            )
            # Equal, ancestor, or descendant with write/delete MUST fail
            for bad_path in (state_dir, parent, sub_in_state):
                with self.assertRaises(PermissionError):
                    pb_landlock.assert_state_dir_protected(
                        [(str(bad_path), pb_landlock.RW_DIR_ACCESS)], state_dir
                    )
                with self.assertRaises(PermissionError):
                    pb_landlock.assert_state_dir_protected(
                        [(str(bad_path), pb_landlock.DELETE_DIR_ACCESS)], state_dir
                    )

    def test_apply_landlock_flags_and_scope_on_mocked_linux(self):
        with tempfile.TemporaryDirectory() as td:
            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir()
            state_dir = pathlib.Path(td) / "state"

            fake_libc = mock.MagicMock()
            fake_libc.prctl.return_value = 0
            # create_ruleset returns fd 99; add_rule and restrict_self return 0
            fake_libc.syscall.side_effect = [99, 0, 0, 0]

            with mock.patch.object(sys, "platform", "linux"), mock.patch.object(
                pb_landlock, "detect_landlock_abi", return_value=8
            ), mock.patch.object(
                pb_landlock, "_get_libc", return_value=fake_libc
            ), mock.patch("os.open", return_value=55), mock.patch("os.close"):
                info = pb_landlock.apply_landlock(
                    fs_rules={str(ro_dir): pb_landlock.RO_DIR_ACCESS},
                    tcp_connect_ports=[3128],
                    restrict_net=True,
                    enable_scope=True,
                    scope_abstract_unix=True,
                    log_new_exec=True,
                    state_dir=state_dir,
                )

            self.assertEqual(info["eff_abi"], 8)
            self.assertEqual(info["restrict_flags"], pb_landlock.LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON)
            self.assertEqual(
                info["scope"],
                pb_landlock.SCOPE_SIGNAL | pb_landlock.SCOPE_ABSTRACT_UNIX_SOCKET,
            )
            self.assertEqual(info["connect"], [3128])
            # Verify restrict_self call received 0x2
            restrict_call_args = fake_libc.syscall.call_args_list[-1][0]
            self.assertEqual(restrict_call_args[0].value, pb_landlock.SYS_LANDLOCK_RESTRICT_SELF)
            self.assertEqual(restrict_call_args[2].value, 0x2)

    def test_apply_seccomp_rules_with_mocked_seccomp_module(self):
        fake_seccomp = mock.MagicMock()
        fake_flt = fake_seccomp.SyscallFilter.return_value
        fake_seccomp.ERRNO.side_effect = lambda e: ("ERRNO", e)
        fake_seccomp.Arg.side_effect = lambda *a: ("Arg", a)

        with mock.patch.object(pb_landlock, "_seccomp_mod", fake_seccomp):
            pb_landlock.apply_seccomp(block_unix=True, block_udp=True, block_io_uring=True)

        calls = [c[0] for c in fake_flt.add_rule.call_args_list]
        syscalls_filtered = [c[1] for c in calls]
        self.assertEqual(syscalls_filtered.count("socket"), 3)
        self.assertIn("io_uring_setup", syscalls_filtered)
        self.assertNotIn("socketpair", syscalls_filtered)
        fake_flt.load.assert_called_once()


class TestCompiler(unittest.TestCase):
    def setUp(self):
        self.caps_v8 = {
            "platform": "linux",
            "landlock_abi": 8,
            "effective_abi": 8,
            "srt_available": True,
            "srt_path": "/usr/local/bin/srt",
            "seccomp_available": True,
        }

    def test_compile_weather_manifest_with_srt_and_node(self):
        vars_map = {
            "WORKSPACE": "/home/lab/proj",
            "SERVER_DIR": "/opt/mcp/weather",
            "TMP": "/tmp",
            "HOME": "/home/lab",
        }
        weather_path = ROOT.parent / "weather.manifest.json"
        if not weather_path.exists():
            weather_path = ROOT.parent / "reference" / "weather.manifest.json"
        loaded = manifest.load_and_validate_manifest(weather_path, vars_map)

        plan = pb_compile.compile_manifest(
            loaded=loaded,
            command=["/usr/local/bin/node", "/opt/mcp/weather/index.js"],
            state_dir="/var/lib/permbridge",
            capabilities=self.caps_v8,
        )

        self.assertTrue(plan.use_srt)
        self.assertIn("srt(bwrap+proxy)", plan.layers)
        self.assertIsNotNone(plan.srt_config)
        self.assertEqual(
            plan.srt_config["network"]["allowedDomains"],
            ["api.weather.com:80", "api.weather.com:443", "alerts.weather.com:80", "alerts.weather.com:443"],
        )
        self.assertEqual(plan.srt_config["network"]["tlsTerminate"], {"enabled": True})
        self.assertEqual(
            plan.srt_config["credentials"]["envVars"],
            [{"name": "WEATHER_KEY", "mode": "mask", "injectHosts": ["api.weather.com"]}],
        )
        self.assertTrue(plan.landlock_config["auto_srt_ports"])
        self.assertTrue(plan.landlock_config["log_new_exec"])
        self.assertTrue(plan.landlock_config["enable_scope"])
        self.assertTrue(plan.landlock_config["block_unix"])
        self.assertTrue(plan.landlock_config["block_udp"])
        self.assertTrue(plan.landlock_config["block_io_uring"])
        self.assertTrue(any("NODE_USE_ENV_PROXY=1" in w for w in plan.warnings))

        # Client configs explicitly enumerate tools (no wildcards)
        cc = plan.client_configs["claude_code"]
        self.assertEqual(
            sorted(cc["permissions"]["allow"]),
            ["mcp__weather__get_alerts", "mcp__weather__get_forecast"],
        )
        self.assertEqual(cc["permissions"]["ask"], [])
        self.assertNotIn("*", json.dumps(plan.client_configs))

        # Launch command uses pb_srt_runner.mjs (without --debug) and `--` after settings
        argv = pb_compile.build_launch_command(
            plan,
            command=["/usr/local/bin/node", "/opt/mcp/weather/index.js"],
            landlock_cfg_path="/tmp/ll.json",
            srt_cfg_path="/tmp/srt.json",
            mode="full",
        )
        self.assertTrue(argv[1].endswith("pb_srt_runner.mjs"))
        self.assertIn("--settings", argv)
        self.assertIn("/tmp/srt.json", argv)
        self.assertNotIn("--debug", argv)
        self.assertIn("--config", argv)
        self.assertEqual(argv[-2:], ["/usr/local/bin/node", "/opt/mcp/weather/index.js"])

        # Fair standalone srt config denies ~/.ssh and ~/.aws and restricts allowWrite
        self.assertIsNotNone(plan.srt_standalone_config)
        deny_read = plan.srt_standalone_config["filesystem"]["denyRead"]
        self.assertIn("/home/lab/.ssh", deny_read)
        self.assertIn("/home/lab/.aws", deny_read)
        self.assertIn("/home/lab/proj", plan.srt_standalone_config["filesystem"]["allowWrite"])

    def test_single_file_write_existing_vs_new_and_client_l3_l4_classification(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ws = root / "ws"
            srv = root / "srv"
            tmp = root / "tmp"
            home = root / "home"
            state = root / "state"
            for d in (ws, srv, tmp, home):
                d.mkdir()
            existing = ws / "existing.txt"
            existing.write_text("hi", encoding="utf-8")

            raw = {
                "manifestVersion": "0.1",
                "server": {"name": "my.srv-one", "version": "1.0.0"},
                "permissions": ["fs.read:${WORKSPACE}/**", "env.read:LANG"],
                "tools": {
                    "safe_read": [],
                    "write_existing": ["fs.write:${WORKSPACE}/existing.txt"],
                    "write_new": ["fs.write:${WORKSPACE}/new_file.txt"],
                    "del_ws": ["fs.delete:${WORKSPACE}/existing.txt"],
                    "run_sh": ["proc.exec:/bin/sh" if os.name != "nt" else "proc.exec:C:/Windows/System32/cmd.exe"],
                },
            }
            vars_map = manifest.default_vars(ws, srv, tmp, home)
            loaded = manifest.load_and_validate_manifest(raw, vars_map, windows=(os.name == "nt"))
            plan = pb_compile.compile_manifest(
                loaded, ["/usr/bin/python3", "srv.py"], state, capabilities=self.caps_v8
            )

        self.assertFalse(plan.use_srt)
        self.assertIsNone(plan.srt_config)
        self.assertEqual(
            [os.path.normcase(os.path.realpath(p)) for p in plan.landlock_config["fs_write_files_existing"]],
            [os.path.normcase(os.path.realpath(existing))],
        )
        self.assertEqual(
            [os.path.normcase(os.path.realpath(p)) for p in plan.landlock_config["fs_write_parents_new"]],
            [os.path.normcase(os.path.realpath(ws))],
        )

        # Server name dots sanitized for Claude Code; L1/L2 -> allow, L3/L4 -> ask
        cc = plan.client_configs["claude_code"]
        self.assertEqual(
            sorted(cc["permissions"]["allow"]),
            ["mcp__my_srv-one__safe_read", "mcp__my_srv-one__write_existing", "mcp__my_srv-one__write_new"],
        )
        self.assertEqual(
            sorted(cc["permissions"]["ask"]),
            ["mcp__my_srv-one__del_ws", "mcp__my_srv-one__run_sh"],
        )
        codex = plan.client_configs["codex"]
        self.assertEqual(codex["tools"]["safe_read"]["approval_mode"], "approve")
        self.assertEqual(codex["tools"]["write_existing"]["approval_mode"], "approve")
        self.assertEqual(codex["tools"]["del_ws"]["approval_mode"], "ask")
        self.assertEqual(codex["tools"]["run_sh"]["approval_mode"], "ask")
        self.assertEqual(codex["env_vars"], ["LANG"])
        agy = plan.client_configs["antigravity"]
        self.assertEqual(agy["rules"]["mcp(my.srv-one/safe_read)"], "allow")
        self.assertEqual(agy["rules"]["mcp(my.srv-one/del_ws)"], "ask")
        self.assertEqual(agy["rules"]["mcp(my.srv-one/run_sh)"], "ask")

    def test_compile_rejects_state_dir_overlap_and_reports_abi_degradation_and_conflicts(self):
        vars_map = {
            "WORKSPACE": "/home/lab/ws",
            "SERVER_DIR": "/opt/mcp/srv",
            "TMP": "/tmp",
            "HOME": "/home/lab",
        }
        unsafe = {
            "manifestVersion": "0.1",
            "server": {"name": "unsafe", "version": "1.0.0"},
            "permissions": ["fs.write:${WORKSPACE}/**"],
        }
        loaded_unsafe = manifest.load_and_validate_manifest(unsafe, vars_map)
        with self.assertRaises(PermissionError):
            pb_compile.compile_manifest(loaded_unsafe, ["python3", "s.py"], "/home/lab/ws/state", self.caps_v8)

        # Backend conflict + ABI v4 degradation + session dev.* disables block_unix
        conflict_manifest = {
            "manifestVersion": "0.1",
            "server": {"name": "clash", "version": "1.0.0"},
            "permissions": [
                "net.http:*.example.com",
                "net.connect:db.internal:5432",
                "net.listen:8080",
                "dev.notify",
            ],
        }
        loaded_clash = manifest.load_and_validate_manifest(conflict_manifest, vars_map)
        caps_v4 = dict(self.caps_v8, effective_abi=4)
        plan = pb_compile.compile_manifest(
            loaded_clash, ["python3", "s.py"], "/var/lib/permbridge", capabilities=caps_v4
        )
        self.assertTrue(plan.use_srt)
        self.assertTrue(plan.conflicts)
        self.assertFalse(plan.landlock_config["block_unix"])
        self.assertFalse(plan.landlock_config["enable_scope"])
        self.assertEqual(plan.landlock_config["max_abi"], 4)
        self.assertIn("*.example.com:80", plan.srt_config["network"]["allowedDomains"])
        self.assertIn("*.example.com:443", plan.srt_config["network"]["allowedDomains"])
        self.assertIn("db.internal:5432", plan.srt_config["network"]["allowedDomains"])
        self.assertTrue(any("ABI v4 < 6" in w for w in plan.warnings))
        self.assertTrue(any("ABI v4 < 7" in w for w in plan.warnings))

    def test_launch_modes(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            vars_map = manifest.default_vars(root, root, root, root)
            loaded = manifest.load_and_validate_manifest(
                {
                    "manifestVersion": "0.1",
                    "server": {"name": "m", "version": "1.0.0"},
                    "permissions": ["net.http:example.com"],
                },
                vars_map,
            )
            plan = pb_compile.compile_manifest(loaded, ["python3", "a.py"], root / "st", self.caps_v8)
            cmd = ["python3", "a.py"]
            srt_only_cmd = pb_compile.build_launch_command(
                plan, cmd, "ll.json", "srt.json", "srt-only", srt_violation_log="v.jsonl"
            )
            self.assertTrue(srt_only_cmd[1].endswith("pb_srt_runner.mjs"))
            self.assertIn("--settings", srt_only_cmd)
            self.assertIn("srt.json", srt_only_cmd)
            self.assertIn("--violation-log", srt_only_cmd)
            self.assertIn("v.jsonl", srt_only_cmd)
            self.assertNotIn("--debug", srt_only_cmd)
            self.assertEqual(srt_only_cmd[-3:], ["--", "python3", "a.py"])

            full_cmd = pb_compile.build_launch_command(
                plan, cmd, "ll.json", "srt.json", "full", srt_violation_log="v.jsonl"
            )
            self.assertTrue(full_cmd[1].endswith("pb_srt_runner.mjs"))
            self.assertIn("v.jsonl", full_cmd)
            self.assertNotIn("--debug", full_cmd)
            self.assertTrue(any(str(a).endswith("pb_landlock.py") for a in full_cmd))

            self.assertEqual(pb_compile.build_launch_command(plan, cmd, "ll.json", mode="gateway-only"), cmd)
            self.assertEqual(pb_compile.build_launch_command(plan, cmd, "ll.json", mode="none"), cmd)
            sb = pb_compile.build_launch_command(plan, cmd, "ll.json", mode="sandbox-only")
            self.assertEqual(sb[0], sys.executable)
            self.assertTrue(sb[1].endswith("pb_landlock.py"))

    def test_wildcard_secret_reports_plaintext_exposure_note(self):
        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}
        raw = {
            "manifestVersion": "0.1",
            "server": {"name": "wild", "version": "1.0.0"},
            "permissions": ["secret.use:API_KEY@*", "net.http:example.com"],
        }
        loaded = manifest.load_and_validate_manifest(raw, vars_map)
        plan = pb_compile.compile_manifest(loaded, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)
        self.assertTrue(any("服务器能看到凭据原文" in w for w in plan.warnings))
        from permbridge import grading
        st, note = grading.enforceability(loaded.process_atoms[0], use_srt=True, abi=8)
        self.assertEqual(st, "不能")
        self.assertIn("服务器能看到凭据原文", note)

    def test_secret_without_covering_net_atom_raises_compile_error(self):
        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}
        raw = {
            "manifestVersion": "0.1",
            "server": {"name": "sec-nonet", "version": "1.0.0"},
            "permissions": ["secret.use:API_KEY@api.example.com", "net.http:other.example.com"],
        }
        loaded = manifest.load_and_validate_manifest(raw, vars_map)
        with self.assertRaises(pb_compile.CompileError) as ctx:
            pb_compile.compile_manifest(loaded, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)
        self.assertIn("api.example.com", str(ctx.exception))

        # *.example.com does NOT cover apex example.com under Chapter 4 host_le
        raw_apex = {
            "manifestVersion": "0.1",
            "server": {"name": "sec-apex", "version": "1.0.0"},
            "permissions": ["secret.use:API_KEY@example.com", "net.http:*.example.com:8443"],
        }
        loaded_apex = manifest.load_and_validate_manifest(raw_apex, vars_map)
        with self.assertRaises(pb_compile.CompileError):
            pb_compile.compile_manifest(loaded_apex, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)

    def test_secret_only_port_80_warns_not_injected(self):
        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}
        raw = {
            "manifestVersion": "0.1",
            "server": {"name": "sec-http80", "version": "1.0.0"},
            "permissions": ["secret.use:API_KEY@api.example.com", "net.http:api.example.com:80"],
        }
        loaded = manifest.load_and_validate_manifest(raw, vars_map)
        plan = pb_compile.compile_manifest(loaded, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)
        self.assertTrue(any("凭据不会被代填" in w for w in plan.warnings))
        self.assertFalse(any("端口号看不出协议" in w for w in plan.warnings))

    def test_secret_default_http_ports_warns_https_protocol_note(self):
        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}
        raw = {
            "manifestVersion": "0.1",
            "server": {"name": "sec-default-http", "version": "1.0.0"},
            "permissions": ["secret.use:API_KEY@api.example.com", "net.http:api.example.com"],
        }
        loaded = manifest.load_and_validate_manifest(raw, vars_map)
        plan = pb_compile.compile_manifest(loaded, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)
        self.assertFalse(any("凭据不会被代填" in w for w in plan.warnings))
        self.assertTrue(
            any("只在 HTTPS 连接里代填；端口号看不出协议，服务器如果用明文访问其他端口，同样不会代填" in w for w in plan.warnings)
        )

    def test_secret_covered_by_wildcard_subdomain_and_connect_8443(self):
        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}
        raw = {
            "manifestVersion": "0.1",
            "server": {"name": "sec-sub-8443", "version": "1.0.0"},
            "permissions": ["secret.use:API_KEY@api.example.com", "net.connect:*.example.com:8443"],
        }
        loaded = manifest.load_and_validate_manifest(raw, vars_map)
        plan = pb_compile.compile_manifest(loaded, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)
        self.assertFalse(any("凭据不会被代填" in w for w in plan.warnings))
        self.assertTrue(
            any("只在 HTTPS 连接里代填；端口号看不出协议，服务器如果用明文访问其他端口，同样不会代填" in w for w in plan.warnings)
        )
        self.assertIn("*.example.com:8443", plan.srt_config["network"]["allowedDomains"])
        self.assertEqual(
            plan.srt_config["credentials"]["envVars"],
            [{"name": "API_KEY", "mode": "mask", "injectHosts": ["api.example.com"]}],
        )

    def test_sandbox_only_disables_srt_and_keeps_landlock_tcp_ports(self):
        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}
        raw = {
            "manifestVersion": "0.1",
            "server": {"name": "sb-net", "version": "1.0.0"},
            "permissions": ["net.http:api.example.com:8080"],
        }
        loaded = manifest.load_and_validate_manifest(raw, vars_map)
        plan = pb_compile.compile_manifest(loaded, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, force_srt=False)
        self.assertFalse(plan.use_srt)
        self.assertFalse(plan.landlock_config["auto_srt_ports"])
        self.assertIn(8080, plan.landlock_config["tcp_connect"])
        self.assertIn(53, plan.landlock_config["tcp_connect"])

    def test_port_range_expansion_boundaries_and_full_wildcard_landlock(self):
        from permbridge import grading, scope

        # Exact small and boundary ranges (<= 1024 distinct ports)
        self.assertEqual(pb_compile._expand_ports([(8000, 8002)]), [8000, 8001, 8002])
        self.assertEqual(pb_compile._expand_ports([(8000, 8002), (8001, 8003)]), [8000, 8001, 8002, 8003])
        self.assertEqual(len(pb_compile._expand_ports([(8000, 9023)])), 1024)

        # Partial wide ranges (> 1024 ports) MUST fail closed, never silently collapse to [lo, hi]
        with self.assertRaises(pb_compile.CompileError):
            pb_compile._expand_ports([(1, 2048)])
        with self.assertRaises(pb_compile.CompileError):
            pb_compile._expand_ports([(1, 65535)])
        with self.assertRaises(pb_compile.CompileError):
            pb_compile._expand_ports([(8000, 9024)])

        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}

        # Full wildcard 1-65535 / * (including split adjacent ranges) compiles accurately in local Landlock mode
        for port_spec in ("*", "1-65535", "1-1000,1001-65535"):
            raw_all = {
                "manifestVersion": "0.1",
                "server": {"name": "net-all", "version": "1.0.0"},
                "permissions": [f"net.connect:*:{port_spec}"],
            }
            loaded_all = manifest.load_and_validate_manifest(raw_all, vars_map)
            plan_all = pb_compile.compile_manifest(loaded_all, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)
            self.assertFalse(plan_all.use_srt)
            self.assertTrue(plan_all.landlock_config["tcp_connect_all"])
            self.assertFalse(plan_all.landlock_config["tcp_bind_all"])
            self.assertEqual(plan_all.landlock_config["tcp_connect"], [])
            self.assertEqual(plan_all.atom_compiled_details[0]["compiled"]["landlock.tcp_connect"], "all (1-65535)")
            st_all, _ = grading.enforceability(loaded_all.process_atoms[0], use_srt=False, abi=8, lang="en")
            self.assertEqual(st_all, "exact")

        # Full wildcard net.listen:1-65535 compiles to tcp_bind_all=True without dropping tcp_connect restriction
        raw_listen_all = {
            "manifestVersion": "0.1",
            "server": {"name": "listen-all", "version": "1.0.0"},
            "permissions": ["net.listen:1-65535"],
        }
        loaded_la = manifest.load_and_validate_manifest(raw_listen_all, vars_map)
        plan_la = pb_compile.compile_manifest(loaded_la, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)
        self.assertTrue(plan_la.landlock_config["tcp_bind_all"])
        self.assertFalse(plan_la.landlock_config["tcp_connect_all"])
        self.assertEqual(plan_la.landlock_config["tcp_bind"], [])

        # Partial wide ranges (> 1024) in Landlock and wide ranges in srt are rejected fail-closed and flagged tightened
        for bad_atom, use_srt_flag in (
            ("net.connect:*:1-2048", False),
            ("net.connect:*:1-600,2000-2600", False),
            ("net.listen:1-2048", False),
            ("net.listen:1-600,2000-2600", False),
            ("net.connect:api.example.com:1-2048", True),
            ("net.connect:api.example.com:1-65535", True),
        ):
            raw_bad = {
                "manifestVersion": "0.1",
                "server": {"name": "wide-bad", "version": "1.0.0"},
                "permissions": [bad_atom],
            }
            loaded_bad = manifest.load_and_validate_manifest(raw_bad, vars_map)
            st_en, reason_en = grading.enforceability(loaded_bad.process_atoms[0], use_srt=use_srt_flag, abi=8, lang="en")
            self.assertEqual(st_en, "tightened", msg=bad_atom)
            self.assertIn("1024", reason_en)
            with self.assertRaises(pb_compile.CompileError, msg=bad_atom):
                pb_compile.compile_manifest(loaded_bad, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8)

        # Multiple disjoint valid ranges (<= 1024 total) compile accurately and match report output
        from permbridge import report
        raw_disjoint = {
            "manifestVersion": "0.1",
            "server": {"name": "net-disjoint", "version": "1.0.0"},
            "permissions": ["net.connect:*:80,443,8000-8002"],
        }
        loaded_dj = manifest.load_and_validate_manifest(raw_disjoint, vars_map)
        plan_dj = pb_compile.compile_manifest(loaded_dj, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, lang="en")
        self.assertFalse(plan_dj.landlock_config["tcp_connect_all"])
        self.assertEqual(plan_dj.landlock_config["tcp_connect"], [80, 443, 8000, 8001, 8002, 53])
        rep_dj = report.generate_report(loaded_dj, plan_dj, lang="en")
        self.assertEqual(rep_dj["atoms"][0]["overall"], "exact")
        self.assertEqual(rep_dj["atoms"][0]["compiled"]["landlock.tcp_connect"], [80, 443, 8000, 8001, 8002])
        # atom_layer_states also stays aligned with tightened wide partial ranges
        st_wide = report.atom_layer_states(
            scope.parse_atom("net.connect:*:1-2048", vars_map), use_srt=False, abi=8, lang="en"
        )
        self.assertEqual(st_wide["sandbox"], "tightened")
        self.assertEqual(st_wide["overall"], "tightened")

        # Verify apply_landlock omits only NET_CONNECT_TCP when tcp_connect_all=True while keeping NET_BIND_TCP handled
        captured_handled_net: list[int] = []
        fake_libc = mock.MagicMock()
        fake_libc.prctl.return_value = 0

        def _fake_syscall(num, *args):
            if num.value == pb_landlock.SYS_LANDLOCK_CREATE_RULESET:
                attr_ptr = args[0]
                captured_handled_net.append(attr_ptr._obj.handled_access_net)
                return 99
            return 0

        fake_libc.syscall.side_effect = _fake_syscall
        with mock.patch.object(sys, "platform", "linux"), \
             mock.patch.object(pb_landlock, "detect_landlock_abi", return_value=8), \
             mock.patch.object(pb_landlock, "_get_libc", return_value=fake_libc), \
             mock.patch("os.close"):
            pb_landlock.apply_landlock(
                fs_rules={},
                tcp_connect_ports=[],
                tcp_bind_ports=[],
                restrict_net=True,
                tcp_connect_all=True,
                tcp_bind_all=False,
            )
        self.assertEqual(captured_handled_net, [pb_landlock.NET_BIND_TCP])
        self.assertTrue(scope.is_all_ports([(1, 1000), (1001, 65535)]))
        self.assertFalse(scope.is_all_ports([(1, 2048)]))

    def test_srt_blockers_secret_port80_cidr_unavailable_and_omitted_tools_layer_c(self):
        from permbridge import grading, report, scope

        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}

        # 1. TLD wildcards (*.com) and loopback hosts (localhost / 127.0.0.1) are tightened under srt
        for blocked_atom in ("net.http:*.com", "net.http:localhost", "net.http:127.0.0.1"):
            pa = scope.parse_atom(blocked_atom, vars_map)
            st, _ = grading.enforceability(pa, use_srt=True, abi=8, lang="en")
            self.assertEqual(st, "tightened", msg=blocked_atom)
            rst = report.atom_layer_states(pa, use_srt=True, abi=8, lang="en")
            self.assertEqual(rst["proxy"], "tightened", msg=blocked_atom)
            self.assertEqual(rst["overall"], "tightened", msg=blocked_atom)

        # 2. Port-80-only secret.use downgrades from exact to tightened in both compile plan and report
        raw_s80 = {
            "manifestVersion": "0.1",
            "server": {"name": "s80", "version": "1.0.0"},
            "permissions": ["secret.use:KEY@api.example.com", "net.http:api.example.com:80"],
        }
        lm_s80 = manifest.load_and_validate_manifest(raw_s80, vars_map)
        pl_s80 = pb_compile.compile_manifest(lm_s80, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, lang="en")
        self.assertEqual(pl_s80.atom_compiled_details[0]["status"], "tightened")
        rep_s80 = report.generate_report(lm_s80, pl_s80, lang="en")
        sec_entry = [a for a in rep_s80["atoms"] if a["atom"].startswith("secret.use")][0]
        self.assertEqual(sec_entry["overall"], "tightened")
        self.assertEqual(sec_entry["proxy"], "tightened")

        # 3. CIDR secret.use is unenforceable (not falsely exact) and warns
        raw_scidr = {
            "manifestVersion": "0.1",
            "server": {"name": "scidr", "version": "1.0.0"},
            "permissions": ["secret.use:KEY@10.0.0.0/8", "net.connect:10.0.0.0/8:443"],
        }
        lm_sc = manifest.load_and_validate_manifest(raw_scidr, vars_map)
        pl_sc = pb_compile.compile_manifest(lm_sc, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, lang="en")
        self.assertFalse(pl_sc.use_srt)
        self.assertEqual(pl_sc.atom_compiled_details[0]["status"], "unenforceable")
        self.assertTrue(any("CIDR" in w for w in pl_sc.warnings))

        # 4. srt_available=False gracefully degrades use_srt=False (or fails if force_srt=True)
        caps_no_srt = dict(self.caps_v8, srt_available=False, srt_path=None)
        raw_nh = {
            "manifestVersion": "0.1",
            "server": {"name": "nh", "version": "1.0.0"},
            "permissions": ["net.http:api.example.com"],
        }
        lm_nh = manifest.load_and_validate_manifest(raw_nh, vars_map)
        pl_ns = pb_compile.compile_manifest(lm_nh, ["python3", "s.py"], "/var/lib/permbridge", caps_no_srt, lang="en")
        self.assertFalse(pl_ns.use_srt)
        self.assertNotIn("srt(bwrap+proxy)", pl_ns.layers)
        self.assertEqual(pl_ns.atom_compiled_details[0]["status"], "relaxed")
        self.assertTrue(any("srt binary not found" in w for w in pl_ns.warnings))
        with self.assertRaises(pb_compile.CompileError):
            pb_compile.compile_manifest(lm_nh, ["python3", "s.py"], "/var/lib/permbridge", caps_no_srt, force_srt=True, lang="en")

        # 5. Omitting tools section must NOT emit empty client enablelists
        self.assertNotIn("allowedTools", pl_ns.client_configs["claude_code"])
        self.assertNotIn("enabled_tools", pl_ns.client_configs["codex"])
        self.assertNotIn("enabledTools", pl_ns.client_configs["antigravity"])
        self.assertIn("note", pl_ns.client_configs["claude_code"])

        # 6. Symlink fs.* path rejected at compile time
        raw_sym = {
            "manifestVersion": "0.1",
            "server": {"name": "symc", "version": "1.0.0"},
            "permissions": ["fs.read:/safe/link/**"],
        }
        lm_sym = manifest.load_and_validate_manifest(raw_sym, vars_map)
        with mock.patch("os.path.islink", side_effect=lambda p: p == "/safe/link"), \
             mock.patch("os.path.realpath", side_effect=lambda p: "/etc" if p == "/safe/link" else p):
            with self.assertRaises(pb_compile.CompileError):
                pb_compile.compile_manifest(lm_sym, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, lang="en")

    def test_cross_module_port_equivalence_consistency(self):
        from permbridge import grading, report

        vars_map = {"WORKSPACE": "/home/lab/ws", "SERVER_DIR": "/opt/mcp/srv", "TMP": "/tmp", "HOME": "/home/lab"}

        # 1. Non-srt CIDR all-port split MUST match L3, tcp_connect_all, report, and Layer C 'ask' policy
        cidr_variants = (
            "net.connect:10.0.0.0/8:*",
            "net.connect:10.0.0.0/8:1-65535",
            "net.connect:10.0.0.0/8:1-1000,1001-65535",
            "net.connect:10.0.0.0/8:30000-65535,1-30000",
        )
        baseline_sig = None
        for atom_text in cidr_variants:
            raw = {
                "manifestVersion": "0.1",
                "server": {"name": "cidr-eq", "version": "1.0.0"},
                "permissions": [],
                "tools": {"scan": [atom_text]},
            }
            lm = manifest.load_and_validate_manifest(raw, vars_map)
            items, _ = grading.grade_manifest(lm.process_atoms, vars_map)
            self.assertEqual(items[0][1], grading.L3, msg=atom_text)
            plan = pb_compile.compile_manifest(lm, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, lang="en")
            rep = report.generate_report(lm, plan, lang="en")
            self.assertFalse(plan.use_srt)
            self.assertTrue(plan.landlock_config["tcp_connect_all"])
            self.assertEqual(plan.client_configs["claude_code"]["permissions"]["ask"], ["mcp__cidr-eq__scan"])
            self.assertEqual(plan.client_configs["claude_code"]["permissions"]["allow"], [])
            self.assertEqual(plan.client_configs["codex"]["tools"]["scan"]["approval_mode"], "ask")
            sig = (
                items[0][1],
                plan.use_srt,
                plan.landlock_config["tcp_connect_all"],
                plan.client_configs["claude_code"],
                plan.client_configs["codex"],
                rep["atoms"][0]["overall"],
            )
            if baseline_sig is None:
                baseline_sig = sig
            else:
                self.assertEqual(sig, baseline_sig, msg=atom_text)

        # 2. Hostname (srt) split all-port variants BOTH grade L3 and BOTH fail closed on wide ports
        for host_atom in ("net.connect:example.com:1-65535", "net.connect:example.com:1-1000,1001-65535"):
            raw_h = {
                "manifestVersion": "0.1",
                "server": {"name": "host-eq", "version": "1.0.0"},
                "permissions": [host_atom],
            }
            lm_h = manifest.load_and_validate_manifest(raw_h, vars_map)
            self.assertEqual(grading.grade_atom(lm_h.process_atoms[0], vars_map)[0], grading.L3, msg=host_atom)
            with self.assertRaises(pb_compile.CompileError, msg=host_atom):
                pb_compile.compile_manifest(lm_h, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, lang="en")

        # 3. Reordered HTTP ports produce identical grading, compile plan, Layer C, and report
        http_sigs = []
        for http_atom in ("net.http:api.example.com:80,443", "net.http:api.example.com:443,80"):
            raw_p = {
                "manifestVersion": "0.1",
                "server": {"name": "http-eq", "version": "1.0.0"},
                "permissions": [],
                "tools": {"get": [http_atom]},
            }
            lm_p = manifest.load_and_validate_manifest(raw_p, vars_map)
            lv = grading.grade_atom(lm_p.process_atoms[0], vars_map)[0]
            plan_p = pb_compile.compile_manifest(lm_p, ["python3", "s.py"], "/var/lib/permbridge", self.caps_v8, lang="en")
            rep_p = report.generate_report(lm_p, plan_p, lang="en")
            http_sigs.append((lv, plan_p.use_srt, plan_p.client_configs["claude_code"], plan_p.client_configs["codex"], rep_p["atoms"][0]["overall"]))
        self.assertEqual(http_sigs[0], http_sigs[1])


if __name__ == "__main__":
    unittest.main()
