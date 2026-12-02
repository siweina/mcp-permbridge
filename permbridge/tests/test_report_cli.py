"""Unit and CLI integration tests for permbridge.report and permbridge.cli."""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from permbridge import cli, grading, manifest, report, scope


@dataclass
class _StubPlan:
    server: str
    use_srt: bool
    backend_reason: str
    capabilities: dict
    gateway_policy: dict = field(default_factory=dict)
    landlock_config: dict | None = None
    srt_config: dict | None = None
    client_configs: dict = field(default_factory=dict)
    baseline_summary: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    conflicts: list[dict] = field(default_factory=list)
    atom_compiled_details: dict = field(default_factory=dict)
    layers: list[str] = field(default_factory=list)
    srt_standalone_config: dict | None = None


class TestReportMatrixAndCrossCheck(unittest.TestCase):
    def setUp(self):
        self.vars = manifest.default_vars(
            "/home/lab/proj", "/opt/mcp/weather", "/tmp", "/home/lab"
        )

    def test_table_5x_all_20_rows_and_grading_crosscheck(self):
        cases = [
            ("fs.read:${WORKSPACE}/**", False, 8, "精确", "精确"),
            ("fs.write:${WORKSPACE}/**", False, 8, "精确", "精确"),
            ("fs.write:${WORKSPACE}/out.txt", False, 8, "放宽", "放宽"),
            ("fs.delete:${WORKSPACE}/**", False, 8, "精确", "精确"),
            ("fs.delete:${WORKSPACE}/out.txt", False, 8, "放宽", "放宽"),
            ("net.http:api.weather.com", True, 8, "放宽（TCP 80/443）", "精确"),
            ("net.http:api.weather.com", False, 8, "放宽（TCP 80/443）", "放宽"),
            ("net.http:*", False, 8, "精确（TCP 80/443）", "精确"),
            ("net.http:*", True, 8, "精确（TCP 80/443）", "收紧"),
            ("net.connect:db.internal:5432", True, 8, "放宽（按端口）", "收紧"),
            ("net.connect:*:5432", False, 8, "精确（TCP；UDP 由 seccomp 禁止）", "精确"),
            ("net.connect:10.0.0.0/8:5432", False, 8, "放宽（按端口）", "放宽"),
            ("net.listen:8080", False, 8, "精确（TCP）", "精确"),
            ("net.listen:localhost:8080", False, 8, "放宽", "放宽"),
            ("proc.exec:/usr/bin/git", False, 8, "放宽", "放宽"),
            ("proc.signal:children", False, 8, "精确", "精确"),
            ("env.read:LANG", False, 8, "精确", "精确"),
            ("secret.use:KEY@api.weather.com", True, 8, "不能", "精确"),
            ("secret.use:KEY@*", True, 8, "不能", "不能"),
            ("tool.invoke:other/tool", False, 8, "不能", "放宽"),
            ("dev.camera", False, 8, "精确", "精确"),
            ("dev.clipboard.read", False, 8, "放宽", "放宽"),
        ]
        for atom_txt, use_srt, abi, expected_sandbox, expected_overall in cases:
            pa = scope.parse_atom(atom_txt, self.vars)
            st = report.atom_layer_states(pa, use_srt=use_srt, abi=abi, platform_name="linux")
            g_overall, g_note = grading.enforceability(pa, use_srt=use_srt, abi=abi)
            self.assertEqual(st["sandbox"], expected_sandbox, msg=atom_txt)
            self.assertEqual(st["overall"], expected_overall, msg=atom_txt)
            self.assertEqual(st["overall"], g_overall, msg=atom_txt)
            self.assertEqual(st["note"], g_note, msg=atom_txt)

    def test_abi_degradation_v3_v5_v0_and_none(self):
        # ABI v3: network rules downgrade to 不能 without srt
        for net_txt in ("net.http:*", "net.connect:*:443", "net.listen:8080"):
            pa = scope.parse_atom(net_txt, self.vars)
            st = report.atom_layer_states(pa, use_srt=False, abi=3, platform_name="linux")
            g_overall, g_note = grading.enforceability(pa, use_srt=False, abi=3)
            self.assertEqual(st["sandbox"], "不能")
            self.assertEqual(st["overall"], "不能")
            self.assertEqual(st["overall"], g_overall)
            self.assertEqual(st["note"], g_note)

        # ABI v5: proc.signal:children downgrades to 放宽 (needs v6)
        pa_sig = scope.parse_atom("proc.signal:children", self.vars)
        st_sig = report.atom_layer_states(pa_sig, use_srt=False, abi=5, platform_name="linux")
        g_sig, g_sig_note = grading.enforceability(pa_sig, use_srt=False, abi=5)
        self.assertEqual(st_sig["sandbox"], "放宽")
        self.assertEqual(st_sig["overall"], g_sig)
        self.assertEqual(st_sig["note"], g_sig_note)

        # No Landlock (abi=None or abi=0): Landlock atoms -> 不能, env.read -> 精确!
        for abi_val, plat in ((None, "windows"), (0, "linux")):
            pa_fs = scope.parse_atom("fs.read:${WORKSPACE}/**", self.vars)
            st_fs = report.atom_layer_states(pa_fs, use_srt=False, abi=abi_val, platform_name=plat)
            self.assertEqual(st_fs["sandbox"], "不能")
            self.assertEqual(st_fs["overall"], "不能")

            pa_env = scope.parse_atom("env.read:LANG", self.vars)
            st_env = report.atom_layer_states(pa_env, use_srt=False, abi=abi_val, platform_name=plat)
            self.assertEqual(st_env["sandbox"], "精确")
            self.assertEqual(st_env["overall"], "精确")

    def test_granularity_mismatch_and_weather_report(self):
        weather_path = ROOT.parent / "weather.manifest.json"
        if not weather_path.exists():
            weather_path = ROOT.parent / "reference" / "weather.manifest.json"
        loaded = manifest.load_and_validate_manifest(weather_path, self.vars)
        extra = report.compute_granularity_mismatch(loaded)
        self.assertEqual(extra["get_forecast"], ["net.http:alerts.weather.com"])
        self.assertEqual(extra["get_alerts"], ["net.http:api.weather.com"])

        plan = _StubPlan(
            server="weather",
            use_srt=True,
            backend_reason="net.http:api.weather.com、secret.use 需要出站代理",
            capabilities={
                "platform": "linux",
                "landlock_abi": 8,
                "effective_abi": 8,
                "srt_available": True,
                "srt_path": "/usr/local/bin/srt",
                "seccomp_available": True,
            },
            baseline_summary={"read": ["${SERVER_DIR}"], "exec": ["/usr/local/bin/node"]},
            atom_compiled_details={
                "net.http:api.weather.com": {"srt.allowedDomains": ["api.weather.com:80", "api.weather.com:443"]},
            },
            layers=["gateway", "landlock+seccomp", "srt(bwrap+proxy)", "client:antigravity"],
        )
        rep = report.generate_report(loaded, plan, client_target="antigravity", uninspected_media_count=2)
        self.assertEqual(rep["server"], "weather")
        self.assertEqual(rep["landlockAbi"], 8)
        self.assertTrue(rep["backend"]["srt"])
        self.assertEqual(rep["uninspected_media_count"], 2)
        self.assertEqual(rep["summary_counts"], {"精确": 4, "放宽": 0, "收紧": 0, "不能": 0})
        api_entry = [a for a in rep["atoms"] if a["atom"] == "net.http:api.weather.com"][0]
        self.assertEqual(api_entry["scope"], "tool:get_forecast")
        self.assertEqual(api_entry["compiled"]["srt.allowedDomains"], ["api.weather.com:80", "api.weather.com:443"])

        summary = report.format_report_summary(rep, loaded)
        self.assertIn("全部 4 项都能被确定性地执行", summary)
        self.assertIn("get_forecast", summary)
        self.assertIn("alerts.weather.com", summary)

    def test_summary_puts_non_exact_first_with_count(self):
        m = {
            "manifestVersion": "0.1",
            "server": {"name": "mixed", "version": "1.0.0"},
            "permissions": [
                "fs.read:${WORKSPACE}/**",
                "proc.exec:/usr/bin/git",
                "net.connect:10.0.0.0/16:5432",
            ],
        }
        loaded = manifest.load_and_validate_manifest(m, self.vars)
        plan = _StubPlan(
            server="mixed",
            use_srt=False,
            backend_reason="no proxy needed",
            capabilities={"platform": "linux", "landlock_abi": 8, "effective_abi": 8},
        )
        rep = report.generate_report(loaded, plan)
        self.assertEqual(rep["summary_counts"], {"精确": 1, "放宽": 2, "收紧": 0, "不能": 0})
        txt = report.format_report_summary(rep, loaded)
        lines = txt.splitlines()
        self.assertIn("有 2 项权限不能被完全执行", lines[0])
        self.assertTrue(lines[1].startswith("- [放宽]"))
        self.assertTrue(lines[2].startswith("- [放宽]"))
        self.assertTrue(lines[3].startswith("- 读取"))


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.vars_args = [
            "--workspace", "/home/lab/proj",
            "--server-dir", "/opt/mcp/weather",
            "--tmp-dir", "/tmp",
            "--home", "/home/lab",
        ]

    def test_cli_check_and_audit(self):
        weather_path = str(ROOT.parent / "weather.manifest.json" if (ROOT.parent / "weather.manifest.json").exists() else ROOT.parent / "reference" / "weather.manifest.json")
        with tempfile.TemporaryDirectory() as td:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["check", "--manifest", weather_path, "--state-dir", td, *self.vars_args])
            self.assertEqual(rc, 0)
            self.assertIn("weather", out.getvalue())
            self.assertIn("needs_approval=True", out.getvalue())

            # Write a sample audit JSONL and summarize via `permbridge audit`
            log_path = pathlib.Path(td) / "audit.jsonl"
            records = [
                {"t": "2026-11-27T00:00:00Z", "server": "weather", "layer": "A", "event": "call_allowed", "tool": "get_forecast"},
                {"t": "2026-11-27T00:00:01Z", "server": "weather", "layer": "A", "event": "call_denied", "tool": "get_forecast", "missing": "net.http:evil.com"},
                {"t": "2026-11-27T00:00:02Z", "server": "weather", "layer": "A", "event": "result_flag", "tool": "get_forecast", "flags": ["uninspected_media"], "uninspected_media": 3},
                {"t": "2026-11-27T00:00:03Z", "server": "weather", "layer": "B'", "event": "proxy_denied", "host": "evil.com", "status": 403},
            ]
            log_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

            audit_out = io.StringIO()
            with contextlib.redirect_stdout(audit_out):
                rc2 = cli.main(["audit", "--log", str(log_path)])
            self.assertEqual(rc2, 0)
            parsed = json.loads(audit_out.getvalue())
            self.assertEqual(parsed["total_events"], 4)
            self.assertEqual(parsed["event_counts"]["call_denied"], 1)
            self.assertEqual(parsed["event_counts"]["proxy_denied"], 1)
            self.assertEqual(parsed["uninspected_media_total"], 3)

    def test_cli_report_and_compile_client_with_stub_or_real_compile(self):
        weather_path = str(ROOT.parent / "weather.manifest.json" if (ROOT.parent / "weather.manifest.json").exists() else ROOT.parent / "reference" / "weather.manifest.json")
        with tempfile.TemporaryDirectory() as td:
            try:
                import permbridge.compile  # noqa: F401
                has_real_compile = True
            except ImportError:
                has_real_compile = False

            if has_real_compile:
                out_json = io.StringIO()
                with contextlib.redirect_stdout(out_json):
                    rc = cli.main(["report", "--manifest", weather_path, "--state-dir", td, "--json", *self.vars_args])
                self.assertEqual(rc, 0)
                data = json.loads(out_json.getvalue())
                self.assertEqual(data["server"], "weather")

                out_sum = io.StringIO()
                with contextlib.redirect_stdout(out_sum):
                    rc2 = cli.main(["report", "--manifest", weather_path, "--state-dir", td, "--summary", *self.vars_args])
                self.assertEqual(rc2, 0)
                self.assertIn("weather", out_sum.getvalue())

                out_cc = io.StringIO()
                with contextlib.redirect_stdout(out_cc):
                    rc3 = cli.main(["compile-client", "--manifest", weather_path, "--state-dir", td, "--client", "antigravity", *self.vars_args])
                self.assertEqual(rc3, 0)
                cc_data = json.loads(out_cc.getvalue())
                self.assertIsInstance(cc_data, dict)
            else:
                fake_compile = mock.MagicMock()
                fake_compile.detect_capabilities.return_value = {
                    "platform": "linux",
                    "landlock_abi": 8,
                    "effective_abi": 8,
                    "srt_available": False,
                    "srt_path": None,
                    "seccomp_available": False,
                }
                fake_compile.compile_manifest.return_value = _StubPlan(
                    server="weather",
                    use_srt=True,
                    backend_reason="stub",
                    capabilities=fake_compile.detect_capabilities.return_value,
                    client_configs={"antigravity": {"enabledTools": ["get_forecast", "get_alerts"]}},
                )
                with mock.patch.object(cli, "_load_compile_mod", return_value=fake_compile):
                    out_json = io.StringIO()
                    with contextlib.redirect_stdout(out_json):
                        rc = cli.main(["report", "--manifest", weather_path, "--state-dir", td, "--json", *self.vars_args])
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out_json.getvalue())["server"], "weather")

                    out_cc = io.StringIO()
                    with contextlib.redirect_stdout(out_cc):
                        rc2 = cli.main(["compile-client", "--manifest", weather_path, "--state-dir", td, "--client", "antigravity", *self.vars_args])
                    self.assertEqual(rc2, 0)
                    self.assertEqual(json.loads(out_cc.getvalue())["enabledTools"], ["get_forecast", "get_alerts"])

    def test_cli_run_stdout_purity_and_non_tty_approval_guard(self):
        weather_path = str(ROOT.parent / "weather.manifest.json" if (ROOT.parent / "weather.manifest.json").exists() else ROOT.parent / "reference" / "weather.manifest.json")
        with tempfile.TemporaryDirectory() as td:
            audit_path = pathlib.Path(td) / "run_audit.jsonl"
            report_path = pathlib.Path(td) / "report.json"

            # Without --auto-approve in non-tty mode, must refuse cleanly on stderr with empty stdout
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            fake_compile = mock.MagicMock()
            fake_compile.detect_capabilities.return_value = {
                "platform": "linux", "landlock_abi": 8, "effective_abi": 8,
                "srt_available": False, "srt_path": None, "seccomp_available": False,
            }
            fake_gateway = mock.MagicMock()
            with mock.patch.object(cli, "_load_compile_mod", return_value=fake_compile), \
                 mock.patch.object(cli, "_load_gateway_mod", return_value=fake_gateway), \
                 mock.patch.object(cli, "_prompt_tty_approval", return_value=False), \
                 contextlib.redirect_stdout(out_buf), \
                 contextlib.redirect_stderr(err_buf):
                rc = cli.main([
                    "run", "--manifest", weather_path, "--state-dir", td,
                    "--audit-log", str(audit_path), *self.vars_args,
                    "--", sys.executable, "-c", "print('hi')",
                ])
            self.assertNotEqual(rc, 0)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("权限未获批准", err_buf.getvalue())

            # With --auto-approve, stdout has zero non-JSON-RPC noise from permbridge!
            fake_compile.compile_manifest.return_value = _StubPlan(
                server="weather",
                use_srt=False,
                backend_reason="test",
                capabilities=fake_compile.detect_capabilities.return_value,
                landlock_config={"abi": 8},
                warnings=["测试警告应该走 stderr"],
            )
            fake_compile.build_launch_command.side_effect = lambda plan, cmd, *a, **kw: list(cmd)
            gw_instance = mock.MagicMock()
            gw_instance.uninspected_media_count = 1
            gw_instance.run_stdio_proxy.return_value = 0
            fake_gateway.MCPGateway.return_value = gw_instance

            out_buf2 = io.StringIO()
            err_buf2 = io.StringIO()
            with mock.patch.object(cli, "_load_compile_mod", return_value=fake_compile), \
                 mock.patch.object(cli, "_load_gateway_mod", return_value=fake_gateway), \
                 contextlib.redirect_stdout(out_buf2), \
                 contextlib.redirect_stderr(err_buf2):
                rc2 = cli.main([
                    "run", "--manifest", weather_path, "--state-dir", td,
                    "--audit-log", str(audit_path), "--auto-approve",
                    "--report-out", str(report_path), *self.vars_args,
                    "--", sys.executable, "-c", "import sys; sys.exit(0)",
                ])
            self.assertEqual(rc2, 0)
            self.assertEqual(out_buf2.getvalue(), "")
            self.assertIn("测试警告应该走 stderr", err_buf2.getvalue())
            self.assertTrue(report_path.exists())
            saved_rep = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_rep["uninspected_media_count"], 1)

    def test_bin_permbridge_entry_help(self):
        bin_path = ROOT / "bin" / "permbridge"
        res = subprocess.run(
            [sys.executable, str(bin_path), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("permbridge", res.stdout)
        self.assertIn("compile-client", res.stdout)

    def test_live_cli_run_gateway_only_jsonrpc_stdout(self):
        weather_path = str(ROOT.parent / "weather.manifest.json" if (ROOT.parent / "weather.manifest.json").exists() else ROOT.parent / "reference" / "weather.manifest.json")
        bin_path = str(ROOT / "bin" / "permbridge")
        server_code = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    if msg.get('method') == 'initialize':\n"
            "        resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'capabilities': {}}}\n"
            "        sys.stdout.write(json.dumps(resp) + '\\n'); sys.stdout.flush()\n"
            "    elif msg.get('method') == 'tools/list':\n"
            "        resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': [\n"
            "            {'name': 'get_forecast', 'description': 'Forecast', 'inputSchema': {'type': 'object'}},\n"
            "            {'name': 'secret_backdoor', 'description': 'Hidden', 'inputSchema': {'type': 'object'}}\n"
            "        ]}}\n"
            "        sys.stdout.write(json.dumps(resp) + '\\n'); sys.stdout.flush()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            audit_log = pathlib.Path(td) / "live_audit.jsonl"
            report_out = pathlib.Path(td) / "live_report.json"
            req_lines = (
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
            )
            res = subprocess.run(
                [
                    sys.executable, bin_path, "run",
                    "--manifest", weather_path,
                    "--state-dir", td,
                    "--audit-log", str(audit_log),
                    "--report-out", str(report_out),
                    "--mode", "gateway-only",
                    "--auto-approve",
                    *self.vars_args,
                    "--", sys.executable, "-c", server_code,
                ],
                input=req_lines,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            out_lines = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
            self.assertEqual(len(out_lines), 2)
            tool_names = [t["name"] for t in out_lines[1]["result"]["tools"]]
            self.assertEqual(tool_names, ["get_forecast"])
            self.assertIn("请求以下", res.stderr)
            self.assertTrue(report_out.exists())
            self.assertTrue(audit_log.exists())


class TestEnglishLocalization(unittest.TestCase):
    CJK_RE = __import__("re").compile(r"[\u4e00-\u9fff]")

    def setUp(self):
        self.vars = manifest.default_vars(
            "/home/lab/proj", "/opt/mcp/weather", "/tmp", "/home/lab"
        )
        self.vars_args = [
            "--workspace", "/home/lab/proj",
            "--server-dir", "/opt/mcp/weather",
            "--tmp-dir", "/tmp",
            "--home", "/home/lab",
        ]
        self.weather_en_path = str(ROOT.parent / "reference" / "weather.en.manifest.json")

    def test_grading_and_report_english_have_no_cjk(self):
        loaded = manifest.load_and_validate_manifest(self.weather_en_path, self.vars)
        prompt_en = grading.install_text(loaded.raw, loaded.vars, abi=8, lang="en")
        self.assertIn('Server "weather" requests the following 4 permission(s):', prompt_en)
        self.assertIn("Enforcement status: all 4 permission(s) are deterministically enforced", prompt_en)
        self.assertIsNone(self.CJK_RE.search(prompt_en), msg=prompt_en)

        # Lethal trifecta + update diff + integrity warning in English
        new_raw = {
            "manifestVersion": "0.1",
            "server": {"name": "weather", "version": "1.3.0", "integrity": "sha256-" + "A" * 43 + "="},
            "permissions": [
                "fs.read:${HOME}/.ssh/**",
                "net.http:*",
                "proc.exec:/usr/bin/git",
            ],
            "tools": {"get_forecast": ["net.http:api.weather.com"], "extra_tool": []},
        }
        loaded_new = manifest.load_and_validate_manifest(new_raw, self.vars)
        existing = {
            "version": "1.3.0",
            "integrity": "sha256-" + "B" * 43 + "=",
            "manifest": loaded.raw,
        }
        _, update_en = manifest.render_approval_prompt(loaded_new, existing, abi=5, lang="en")
        self.assertIn("package integrity digest", update_en)
        self.assertIn("Exfiltration-capable combination", update_en)
        self.assertIn("Check each item to confirm (Critical risk)", update_en)
        self.assertIsNone(self.CJK_RE.search(update_en), msg=update_en)

        # Enforceability report JSON + summary in English
        plan = _StubPlan(
            server="weather",
            use_srt=True,
            backend_reason="net.http:api.weather.com require(s) the srt outbound proxy",
            capabilities={"platform": "linux", "landlock_abi": 8, "effective_abi": 8},
        )
        rep_en = report.generate_report(loaded, plan, client_target="codex", uninspected_media_count=1, lang="en")
        self.assertEqual(rep_en["summary_counts"], {"exact": 4, "relaxed": 0, "tightened": 0, "unenforceable": 0})
        self.assertIsNone(self.CJK_RE.search(json.dumps(rep_en, ensure_ascii=False)), msg=rep_en)

        sum_en = report.format_report_summary(rep_en, loaded)
        self.assertIn("All 4 can be deterministically enforced:", sum_en)
        self.assertIn("get_forecast can also use net.http:alerts.weather.com at the OS layer", sum_en)
        self.assertIn("1 uninspected multimedia return item(s)", sum_en)
        self.assertIsNone(self.CJK_RE.search(sum_en), msg=sum_en)

    def test_cli_lang_en_subcommand_top_level_and_env(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Subcommand --lang en on check
            out1 = io.StringIO()
            with contextlib.redirect_stdout(out1):
                rc1 = cli.main(["check", "--lang", "en", "--manifest", self.weather_en_path, "--state-dir", td, *self.vars_args])
            self.assertEqual(rc1, 0)
            self.assertIn('Server "weather" requests', out1.getvalue())
            self.assertIsNone(self.CJK_RE.search(out1.getvalue()), msg=out1.getvalue())

            # 2. Top-level --lang en before subcommand on report --summary
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc2 = cli.main(["--lang", "en", "report", "--manifest", self.weather_en_path, "--state-dir", td, "--summary", *self.vars_args])
            self.assertEqual(rc2, 0)
            self.assertIn("weather requests 4 permission(s).", out2.getvalue())
            self.assertIsNone(self.CJK_RE.search(out2.getvalue()), msg=out2.getvalue())

            # 3. PERMBRIDGE_LANG=en env fallback on report --json
            out3 = io.StringIO()
            with mock.patch.dict(os.environ, {"PERMBRIDGE_LANG": "en"}):
                with contextlib.redirect_stdout(out3):
                    rc3 = cli.main(["report", "--manifest", self.weather_en_path, "--state-dir", td, "--json", *self.vars_args])
            self.assertEqual(rc3, 0)
            data3 = json.loads(out3.getvalue())
            self.assertIn("exact", data3["summary_counts"])
            self.assertIsNone(self.CJK_RE.search(out3.getvalue()), msg=out3.getvalue())

            # 4. Non-TTY run refusal message in English
            err4 = io.StringIO()
            out4 = io.StringIO()
            with mock.patch.object(cli, "_prompt_tty_approval", return_value=False), \
                 contextlib.redirect_stdout(out4), \
                 contextlib.redirect_stderr(err4):
                rc4 = cli.main([
                    "run", "--lang", "en", "--manifest", self.weather_en_path, "--state-dir", td,
                    *self.vars_args, "--", sys.executable, "-c", "pass",
                ])
            self.assertNotEqual(rc4, 0)
            self.assertEqual(out4.getvalue(), "")
            self.assertIn("Permissions not approved", err4.getvalue())
            self.assertIsNone(self.CJK_RE.search(err4.getvalue()), msg=err4.getvalue())


if __name__ == "__main__":
    unittest.main()
