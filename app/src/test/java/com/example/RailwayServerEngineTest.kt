package com.example

import com.example.network.NetworkRouteMode
import com.example.network.NetworkRouteParser
import com.example.network.NetworkRouteSettings
import com.example.network.RailwayServerGenerator
import com.example.python.PyLockCipher
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RailwayServerEngineTest {

  @Test
  fun `railway server v16 linux compressed bootstrap stays under limit and preserves required invariants`() {
    val serverPy = RailwayServerGenerator.generateServerPy()
    assertEquals(16, RailwayServerGenerator.SERVER_REV)
    val dockerfile = RailwayServerGenerator.generateDockerfile()
    assertTrue(dockerfile.contains("FROM ubuntu:24.04\n"))
    assertTrue(dockerfile.contains("python3 python3-pip python3-dev ca-certificates curl wget git unzip"))
    assertTrue(dockerfile.contains("openssl procps sqlite3 iproute2 build-essential"))
    assertTrue(dockerfile.contains("uv pip install --system --break-system-packages"))

    val requiredSubstrings = listOf(
      "A9X_HDR_V7|",
      "A9XBD_HDR_V5|",
      "ARAPP501_FILE_V1|",
      "_unlock_a9x_v7",
      "_unlock_stealth_py",
      "_unwrap_layers",
      "_find_entry_point",
      "_ensure_script_imports",
      "_ensure_site_hook_dir",
      "_SITE_HOOK_CODE",
      "\"google\": \"protobuf\"",
      "AR_NO_AUTOPATH",
      "_installed_pkg_set",
      "_detect_linux_distro",
      "_ensure_linux_tools",
      "\"uv\"",
      "\"/usr/local/bin/uv\"",
      "--prefer-binary",
      "@app.get(\"/\")",
      "@app.get(\"/health\")",
      "@app.get(\"/healthcheck\")",
      "@app.post(\"/setup\")",
      "@app.get(\"/setup/status\")",
      "@app.post(\"/session/start\")",
      "@app.get(\"/session/logs\")",
      "@app.post(\"/session/stdin\")",
      "@app.post(\"/session/stop\")",
      "@app.post(\"/session/delete-accounts\")",
      "@app.get(\"/tunnel/poll\")",
      "@app.post(\"/tunnel/io\")",
      "_TunnelBroker",
      "_build_child_env",
      "\"TZ\": \"Asia/Dhaka\"",
      "\"AR_ROUTE_MODE\"",
      "sessionIntegrityTag",
      "_ENDED_SESSIONS",
      "_unmask_shield_key",
      "_is_stealth_py_stub",
      "eff_pwd = shield_pwd or secret",
      "proc.stdin.write((eff_pwd + \"\\n\").encode(\"utf-8\"))",
      "import select",
      "import pty",
      "os.read(fd, 4096)",
      "\"rev\": ${RailwayServerGenerator.SERVER_REV}",
      "\"service\": \"linux-ubuntu-runner\"",
      "\"image\": os.environ.get(\"ARIYAN_SERVER_IMAGE\", \"\")",
      "/data/runner/workspace",
      "_extract_zip_into",
      "_get_persistent_workdir",
      "_write_workspace_file",
      "_wipe_dir_contents",
      "_cleanup_all_workspaces",
      "_terminate_session_proc",
      "_cleanup_stale_workdirs",
      "os.killpg(",
      "_compute_bind_args",
    )
    requiredSubstrings.forEach { marker ->
      assertTrue("Missing marker: $marker", serverPy.contains(marker))
    }

    assertFalse(serverPy.contains("_check_a9xrw_expired"))
    assertFalse(serverPy.contains("ARIYAN_AUTH_FD"))

    val bootB64 = RailwayServerGenerator.generateCompressedBootstrapB64()
    assertTrue(
      "Compressed bootstrap must fit well under Railway 32KB env limit (actual: ${bootB64.length})",
      bootB64.isNotBlank() && bootB64.length < 24_000,
    )
    assertFalse(bootB64.contains('\n'))
    val decompressed = GZIPInputStream(Base64.getDecoder().decode(bootB64).inputStream()).use {
      String(it.readBytes(), Charsets.UTF_8)
    }
    assertEquals(serverPy, decompressed)
  }

  @Test
  fun `generated railway server compiles cleanly and handles nested zip entry resolution plus pty interactive io`() {
    val serverPy = RailwayServerGenerator.generateServerPy()
    val tmpDir = File(System.getProperty("java.io.tmpdir"), "rw_test_${System.nanoTime()}").apply { mkdirs() }
    try {
      val serverFile = File(tmpDir, "railway_server.py")
      serverFile.writeText(serverPy, Charsets.UTF_8)

      // 1. Validate exact Python syntax via py_compile
      val compileProc = ProcessBuilder("python3", "-m", "py_compile", serverFile.absolutePath)
        .redirectErrorStream(true)
        .start()
      assertTrue(compileProc.waitFor(10, TimeUnit.SECONDS))
      val compileOut = compileProc.inputStream.readBytes().toString(Charsets.UTF_8)
      assertEquals("python3 py_compile failed: $compileOut", 0, compileProc.exitValue())

      // 2. Verify stealth key unmask + PYLOCK01 multi-layer zip unpacking + recursive entry resolution + PTY Termux I/O
      val masterKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
      val masterKeyB64 = Base64.getEncoder().encodeToString(masterKey)
      val shieldKeyB64 = PyLockCipher.computeMaskedShieldKeyB64(masterKey)
      val expectedPwd = PyLockCipher.withUnmaskedAppShieldPassword { it }

      val innerMainScript = """
        import os, sys
        sz = os.get_terminal_size()
        print(f"LOGO_BANNER_TTY={sys.stdout.isatty()}:{sz.columns}x{sz.lines}")
        print("[1] Option One")
        print("[2] Option Two")
        choice = input("Choose [1/2]: ")
        print(f"SELECTED={choice}")
      """.trimIndent() + "\n"
      val pylockMain = PyLockCipher.encryptToLoaderScript(
        sourceText = innerMainScript,
        password = "CustomUserVaultKey!",
        iterations = 2_000,
      )

      val zipBaos = ByteArrayOutputStream()
      ZipOutputStream(zipBaos).use { zos ->
        zos.putNextEntry(ZipEntry("nested-repo/__init__.py"))
        zos.write("# empty init\n".toByteArray(Charsets.UTF_8))
        zos.closeEntry()
        zos.putNextEntry(ZipEntry("nested-repo/helper.py"))
        zos.write("HELPER_OK = True\n".toByteArray(Charsets.UTF_8))
        zos.closeEntry()
        zos.putNextEntry(ZipEntry("nested-repo/main.py"))
        zos.write(pylockMain.toByteArray(Charsets.UTF_8))
        zos.closeEntry()
      }
      val payloadB64 = Base64.getEncoder().encodeToString(zipBaos.toByteArray())

      // Harness stubs only third-party flask & Crypto modules so offline CI tests real stdlib PTY, zipfile, unmask, and entry resolution.
      val harness = """
        import base64, json, os, sys, tempfile, types, time
        sys.modules["flask"] = types.ModuleType("flask")
        class _DummyFlask:
            def __init__(self, *a, **kw): pass
            def get(self, *a, **kw): return lambda f: f
            def post(self, *a, **kw): return lambda f: f
        sys.modules["flask"].Flask = _DummyFlask
        sys.modules["flask"].jsonify = lambda obj=None, **kw: obj if obj is not None else kw
        sys.modules["flask"].request = types.SimpleNamespace(headers={}, args={}, get_json=lambda **kw: {})
        sys.modules["Crypto"] = types.ModuleType("Crypto")
        sys.modules["Crypto.Cipher"] = types.ModuleType("Crypto.Cipher")
        sys.modules["Crypto.Cipher"].AES = types.SimpleNamespace(MODE_GCM=11)

        persistent_ws = tempfile.mkdtemp(prefix="rw_persistent_ws_")
        os.environ["ARIYAN_WORKSPACE_DIR"] = persistent_ws

        import importlib.util
        spec = importlib.util.spec_from_file_location("rw_mod", ${jsonQuote(serverFile.absolutePath)})
        rw = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rw)

        app_key = base64.b64decode(${jsonQuote(masterKeyB64)})
        recovered = rw._unmask_shield_key(${jsonQuote(shieldKeyB64)}, app_key)
        assert recovered == ${jsonQuote(expectedPwd)}, "Unmasked shield key mismatch"

        wd = rw.Path(tempfile.mkdtemp(prefix="rw_pty_test_"))
        st = rw._unpack_into_workspace(
            wd,
            base64.b64decode(${jsonQuote(payloadB64)}),
            "CustomUserVaultKey!",
            recovered,
            app_key,
            int(time.time() * 1000),
            "bundle.zip",
        )
        assert st == "OK", f"Unpack failed: {st}"
        entry = rw._find_entry_point(wd)
        assert entry is not None and entry.name == "main.py", f"Wrong entry point: {entry}"

        # Run full interactive PTY session directly via _runner-like endpoints
        rw.request.headers = {"Authorization": "Bearer " + "x" * 24}
        payload_req = {
            "sessionId": "pty_1",
            "payloadB64": ${jsonQuote(payloadB64)},
            "appKeyB64": ${jsonQuote(masterKeyB64)},
            "shieldKeyB64": ${jsonQuote(shieldKeyB64)},
            "secret": "CustomUserVaultKey!",
            "nowEpochMs": int(time.time() * 1000),
            "payloadFileName": "bundle.zip",
        }
        rw.request.get_json = lambda **kw: payload_req
        res = rw.session_start()
        assert res["ok"] is True, f"session_start failed: {res}"

        lines = []
        offset = 0
        sent_input = False
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            rw.request.args = {"sessionId": "pty_1", "after": str(offset)}
            lp = rw.session_logs()
            if lp["lines"]:
                lines.extend(lp["lines"])
                offset = lp["nextOffset"]
            joined = "\n".join(lines)
            if not sent_input and "Choose [1/2]:" in joined:
                rw.request.get_json = lambda **kw: {"sessionId": "pty_1", "input": "1"}
                assert rw.session_stdin()["ok"] is True
                sent_input = True
            if not lp["running"]:
                break
            time.sleep(0.05)

        joined = "\n".join(lines)
        assert "LOGO_BANNER_TTY=True:80x24" in joined, f"Missing PTY banner: {joined}"
        assert "[1] Option One" in joined and "[2] Option Two" in joined, f"Missing options: {joined}"
        assert "SELECTED=1" in joined, f"Missing stdin echo result: {joined}"

        # 3. Verify sitecustomize.py compiles cleanly, alias resolution, escaped-newline scanning, and AR_NO_AUTOPATH guard
        import py_compile, subprocess
        assert rw._resolve_pip_pkg("google") == "protobuf"
        assert rw._resolve_pip_pkg("google.protobuf") == "protobuf"
        assert rw._resolve_pip_pkg("google.protobuf.descriptor") == "protobuf"
        assert rw._resolve_pip_pkg("Crypto.Cipher") == "pycryptodome"
        hook_dir = rw._ensure_site_hook_dir()
        assert hook_dir and (rw.Path(hook_dir) / "sitecustomize.py").is_file()
        py_compile.compile(str(rw.Path(hook_dir) / "sitecustomize.py"), doraise=True)

        # Verify AR_NO_AUTOPATH=1 prevents _AutoPipFinder registration
        res_guard = subprocess.run(
            [sys.executable, "-c", "import sys; print(any(getattr(f,'__name__','')=='_AutoPipFinder' for f in sys.meta_path))"],
            env={**os.environ, "PYTHONPATH": hook_dir, "AR_NO_AUTOPATH": "1"},
            capture_output=True, text=True, check=True,
        )
        assert res_guard.stdout.strip() == "False", f"Guard failed: {res_guard.stdout}"

        # Verify escaped-newline _make_module('thunderFF_pb2', ...) import scan triggers protobuf pip resolution
        pb_dir = rw.Path(tempfile.mkdtemp(prefix="rw_pb_scan_"))
        pb_main = pb_dir / "main.py"
        pb_main.write_text("_make_module('thunderFF_pb2', '# -*- coding: utf-8 -*-\\nfrom google.protobuf import descriptor\\n')", encoding="utf-8")
        pip_calls = []
        orig_run = rw.subprocess.run
        orig_find = rw.importlib.util.find_spec
        def _fake_find(name, *a, **kw):
            if name == "fakegooglepkg" or name.startswith("fakegooglepkg."):
                return None
            return orig_find(name, *a, **kw)
        pb_main.write_text("_make_module('thunderFF_pb2', '# -*- coding: utf-8 -*-\\nfrom fakegooglepkg.protobuf import descriptor\\n')", encoding="utf-8")
        def _fake_run(cmd, **kw):
            pip_calls.append(cmd)
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        rw.subprocess.run = _fake_run
        rw.importlib.util.find_spec = _fake_find
        try:
            logs = []
            rw._ensure_script_imports(pb_main, pb_dir, logs.append)
        finally:
            rw.subprocess.run = orig_run
            rw.importlib.util.find_spec = orig_find
        assert any("fakegooglepkg" in c for c in pip_calls), f"Expected fakegooglepkg install call, got: {pip_calls}"

        # Verify _AutoPipFinder does not raise NameError on submodule imports with non-empty path
        sub_pkg_dir = pb_dir / "localpkg"
        sub_pkg_dir.mkdir(parents=True, exist_ok=True)
        (sub_pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (sub_pkg_dir / "sub.py").write_text("VAL = 42\n", encoding="utf-8")
        res_sub = subprocess.run(
            [sys.executable, "-c", "import localpkg.sub; print(localpkg.sub.VAL)\ntry:\n import nonexistent_subpkg.inner\nexcept ImportError:\n print('IMPORT_ERR_OK')"],
            cwd=str(pb_dir),
            env={**os.environ, "PYTHONPATH": f"{pb_dir}{os.pathsep}{hook_dir}", "ARIYAN_WORKSPACE_DIR": str(pb_dir)},
            capture_output=True, text=True, check=True,
        )
        assert "42" in res_sub.stdout and "IMPORT_ERR_OK" in res_sub.stdout, f"Submodule import test failed: {res_sub.stdout} {res_sub.stderr}"

        # 4. Verify _build_child_env sets C.UTF-8 locale, TZ=Asia/Dhaka, writable HOME, route proxies, and strips ARIYAN_BOOT_PY / RAILWAY_* secrets
        os.environ["ARIYAN_BOOT_PY"] = "secret_boot"
        os.environ["RAILWAY_RUNNER_SHARED_SECRET"] = "top_secret"
        tb = rw._TunnelBroker()
        tb.start()
        try:
            env_bd = rw._build_child_env(hook_dir, "DEVICE_BD_IP", "", tb, pb_dir)
            assert env_bd["TZ"] == "Asia/Dhaka"
            assert env_bd["LANG"] == "C.UTF-8"
            assert env_bd["LC_ALL"] == "C.UTF-8"
            assert env_bd["HOME"] not in ("/", "/tmp") or os.path.isdir(env_bd["HOME"])
            assert env_bd["HTTP_PROXY"] == f"http://127.0.0.1:{tb.http_port}"
            assert env_bd["ALL_PROXY"] == f"socks5h://127.0.0.1:{tb.socks_port}"
            assert "ARIYAN_BOOT_PY" not in env_bd
            assert "RAILWAY_RUNNER_SHARED_SECRET" not in env_bd

            # 5. Verify _TunnelBroker HTTP CONNECT & SOCKS5 relay loop end-to-end
            import socket as _sock, threading as _th
            stop_relay = _th.Event()
            def _phone_relay():
                while not stop_relay.is_set():
                    evs = tb.poll_events(100) or []
                    for ev in evs:
                        if ev["t"] == "open":
                            tb.push_from_device([{"t": "opened", "id": ev["id"], "ok": True}])
                        elif ev["t"] == "data":
                            raw = base64.b64decode(ev["d"])
                            tb.push_from_device([{"t": "data", "id": ev["id"], "d": base64.b64encode(b"ACK:" + raw).decode("ascii")}])
            t_rel = _th.Thread(target=_phone_relay, daemon=True)
            t_rel.start()

            try:
                s_http = _sock.create_connection(("127.0.0.1", tb.http_port), timeout=5)
                s_http.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                resp_hdr = s_http.recv(1024)
                assert b"200 Connection Established" in resp_hdr, f"Bad CONNECT reply: {resp_hdr}"
                s_http.sendall(b"PING_BD")
                echo_http = s_http.recv(1024)
                assert echo_http == b"ACK:PING_BD", f"Bad HTTP relay data: {echo_http}"
                s_http.close()

                s_socks = _sock.create_connection(("127.0.0.1", tb.socks_port), timeout=5)
                s_socks.sendall(b"\x05\x01\x00")
                assert s_socks.recv(2) == b"\x05\x00"
                host_b = b"api.bd.test"
                s_socks.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + b"\x01\xbb")
                assert s_socks.recv(10)[:2] == b"\x05\x00"
                s_socks.sendall(b"SOCKS_BD")
                echo_socks = s_socks.recv(1024)
                assert echo_socks == b"ACK:SOCKS_BD", f"Bad SOCKS5 relay data: {echo_socks}"
                s_socks.close()
            finally:
                stop_relay.set()
        finally:
            tb.stop()
            os.environ.pop("ARIYAN_BOOT_PY", None)
            os.environ.pop("RAILWAY_RUNNER_SHARED_SECRET", None)

        # 6. Verify session_stop() kills process group + removes ALL workspace files (including 0o444 .py,
        # accounts.json, state.dat, nested dirs, dotfiles) while preserving Python modules & sitecustomize hook.
        stale_dir = rw.Path(tempfile.gettempdir()) / f"ariyan_stale_{os.getpid()}"
        stale_dir.mkdir(parents=True, exist_ok=True)
        (stale_dir / "old.py").write_text("print('stale')", encoding="utf-8")
        os.chmod(stale_dir / "old.py", 0o444)

        import textwrap
        child_script = textwrap.dedent('''
            import os, pathlib, subprocess, sys, time
            pathlib.Path("accounts.json").write_text('{"acc": 1}', encoding="utf-8")
            pathlib.Path("state.dat").write_text("SHOULD_BE_REMOVED", encoding="utf-8")
            sub = pathlib.Path("cache/sub")
            sub.mkdir(parents=True, exist_ok=True)
            (sub / "session.db").write_bytes(b"SQLITE_TEMP")
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            pathlib.Path("child.pid").write_text(str(child.pid), encoding="utf-8")
            print(f"SPAWNED_PID={child.pid}", flush=True)
            time.sleep(60)
        ''')
        import zipfile as _zf
        stop_buf = rw.io.BytesIO()
        with _zf.ZipFile(stop_buf, "w") as zout:
            zout.writestr("main.py", child_script)
            zout.writestr("bot.session", b"SESSION_DATA")
        stop_payload_b64 = base64.b64encode(stop_buf.getvalue()).decode("ascii")
        rw.request.get_json = lambda **kw: {
            "sessionId": "stop_pg_1",
            "payloadB64": stop_payload_b64,
            "appKeyB64": "",
            "shieldKeyB64": "",
            "secret": "",
            "nowEpochMs": int(time.time() * 1000),
            "payloadFileName": "stop_bundle.zip",
        }
        res_stop_start = rw.session_start()
        assert res_stop_start["ok"] is True
        with rw._SESSIONS_LOCK:
            stop_wd = rw._SESSIONS["stop_pg_1"]["workdir"]
        assert str(stop_wd) == str(rw.Path(persistent_ws))

        spawned_pid = None
        off2 = 0
        dl2 = time.monotonic() + 6.0
        while time.monotonic() < dl2:
            rw.request.args = {"sessionId": "stop_pg_1", "after": str(off2)}
            lp2 = rw.session_logs()
            for ln in lp2.get("lines", []):
                if "SPAWNED_PID=" in ln:
                    spawned_pid = int(ln.split("SPAWNED_PID=", 1)[1].strip())
            off2 = lp2["nextOffset"]
            if spawned_pid is not None:
                break
            time.sleep(0.05)
        assert spawned_pid is not None, "Child PID was not spawned in time"

        rw.request.get_json = lambda **kw: {"sessionId": "stop_pg_1"}
        stop_reply = rw.session_stop()
        assert stop_reply["ok"] is True and stop_reply["stopped"] is True
        assert stop_reply["cleaned"] is True and stop_reply["persisted"] is False
        assert stop_wd.exists(), f"Workspace root folder must still exist (empty): {stop_wd}"
        leftovers = list(stop_wd.iterdir())
        assert leftovers == [], f"Workspace must be completely empty after stop, found: {leftovers}"
        assert not stale_dir.exists(), f"Stale dir was not cleaned on stop: {stale_dir}"
        assert (rw.Path(hook_dir) / "sitecustomize.py").is_file(), "Python module hook must remain intact after stop"

        # Confirm next ON downloads & unpacks fresh into the clean workspace
        run2_script = textwrap.dedent('''
            import pathlib
            exists_old = pathlib.Path("state.dat").exists()
            print(f"FRESH_START={not exists_old}", flush=True)
        ''')
        starter_buf = rw.io.BytesIO()
        with _zf.ZipFile(starter_buf, "w") as zout:
            zout.writestr("main.py", run2_script)
            zout.writestr("accounts.json", '{"fresh": true}')
        rw.request.get_json = lambda **kw: {
            "sessionId": "persist_2",
            "payloadB64": base64.b64encode(starter_buf.getvalue()).decode("ascii"),
            "appKeyB64": "",
            "shieldKeyB64": "",
            "secret": "",
            "nowEpochMs": int(time.time() * 1000),
            "payloadFileName": "run2.zip",
        }
        assert rw.session_start()["ok"] is True
        lines2 = []
        off3 = 0
        dl3 = time.monotonic() + 6.0
        while time.monotonic() < dl3:
            rw.request.args = {"sessionId": "persist_2", "after": str(off3)}
            lp3 = rw.session_logs()
            lines2.extend(lp3.get("lines", []))
            off3 = lp3["nextOffset"]
            if not lp3["running"]:
                break
            time.sleep(0.05)
        assert "FRESH_START=True" in "\n".join(lines2), f"Old file leaked into next start: {lines2}"
        assert (stop_wd / "accounts.json").read_text(encoding="utf-8") == '{"fresh": true}'

        # Confirm session_logs keeps offset monotonic across baseOffset trimming
        with rw._SESSIONS_LOCK:
            rw._SESSIONS["persist_2"]["lines"] = ["trimmed_tail_1", "trimmed_tail_2"]
            rw._SESSIONS["persist_2"]["baseOffset"] = 4000
        rw.request.args = {"sessionId": "persist_2", "after": "4001"}
        lp_trim = rw.session_logs()
        assert lp_trim["lines"] == ["trimmed_tail_2"] and lp_trim["nextOffset"] == 4002

        # Confirm delete-accounts deletes accounts.json while leaving fresh main.py until stop
        rw.request.get_json = lambda **kw: {"sessionId": "persist_2"}
        del_reply = rw.session_delete_accounts()
        assert del_reply["ok"] is True and del_reply["count"] == 1
        assert not (stop_wd / "accounts.json").exists(), "accounts.json was not deleted by session_delete_accounts"
        assert (stop_wd / "main.py").exists(), "Non-account files remain until session_stop"

        # Now stop persist_2 and verify workspace is clean again
        rw.request.get_json = lambda **kw: {"sessionId": "persist_2"}
        stop_reply2 = rw.session_stop()
        assert stop_reply2["ok"] is True and stop_reply2["cleaned"] is True
        assert list(stop_wd.iterdir()) == [], f"Workspace not clean after second stop: {list(stop_wd.iterdir())}"

        # Confirm spawned child process in the process group was killed (SIGKILL/SIGTERM -> no ESRCH fallback)
        time.sleep(0.15)
        child_alive = True
        try:
            os.kill(spawned_pid, 0)
        except ProcessLookupError:
            child_alive = False
        assert not child_alive, f"Orphan child PID {spawned_pid} survived session_stop()"

        # Confirm _compute_bind_args emits free candidate ports and skips occupied ports
        dummy_sock = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        dummy_sock.bind(("127.0.0.1", 0))
        occ_port = dummy_sock.getsockname()[1]
        dummy_sock.listen(1)
        try:
            os.environ["PORT"] = str(occ_port)
            bind_args = rw._compute_bind_args()
            assert f"-b 0.0.0.0:{occ_port}" not in bind_args or "-b 0.0.0.0:8080" in bind_args
        finally:
            os.environ.pop("PORT", None)
            dummy_sock.close()

        print("PTY_HARNESS_OK")
      """.trimIndent()

      val harnessFile = File(tmpDir, "run_harness.py")
      harnessFile.writeText(harness, Charsets.UTF_8)
      val runProc = ProcessBuilder("python3", harnessFile.absolutePath)
        .redirectErrorStream(true)
        .start()
      assertTrue("Python PTY harness timed out", runProc.waitFor(15, TimeUnit.SECONDS))
      val runOut = runProc.inputStream.readBytes().toString(Charsets.UTF_8)
      assertEquals("PTY harness failed:\n$runOut", 0, runProc.exitValue())
      assertTrue("Expected PTY_HARNESS_OK in:\n$runOut", runOut.contains("PTY_HARNESS_OK"))
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun `network route parser normalizes proxies and blocks loopback or private SSRF targets`() {
    assertEquals("http://103.10.20.30:8080", NetworkRouteParser.normalizeProxyUrl("103.10.20.30:8080"))
    assertEquals(
      "http://bduser:bdpass@103.10.20.30:8080",
      NetworkRouteParser.normalizeProxyUrl("103.10.20.30:8080:bduser:bdpass"),
    )
    assertEquals(
      "socks5h://u1:p1@45.67.89.10:1080",
      NetworkRouteParser.normalizeProxyUrl("socks5://u1:p1@45.67.89.10:1080"),
    )
    assertEquals(
      "socks5h://u1:****@45.67.89.10:1080",
      NetworkRouteParser.maskProxyForUi("socks5://u1:p1@45.67.89.10:1080"),
    )
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("http://127.0.0.1:8080"))
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("http://192.168.1.10:3128"))
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("socks5://localhost:1080"))
    assertEquals("", NetworkRouteParser.normalizeProxyUrl("http://10.0.0.5:8080"))
    assertEquals(NetworkRouteMode.DIRECT_ASIA, NetworkRouteSettings().mode)
    assertEquals(NetworkRouteMode.DIRECT_ASIA, NetworkRouteMode.fromWire(null))
  }

  @Test
  fun `railway logs page distinguishes transient errors from permanent session absence`() {
    val transientPage = com.example.network.RailwayLogsPage(
      ok = false,
      transientError = true,
      errorMessage = "Log poll HTTP 502",
    )
    assertTrue(transientPage.transientError)
    assertFalse(transientPage.sessionMissing)

    val endedPage = com.example.network.RailwayLogsPage(
      ok = false,
      running = false,
      sessionMissing = true,
      transientError = false,
    )
    assertTrue(endedPage.sessionMissing)
    assertFalse(endedPage.transientError)
  }

  private fun jsonQuote(value: String): String {
    val escaped = value
      .replace("\\", "\\\\")
      .replace("\"", "\\\"")
      .replace("\n", "\\n")
      .replace("\r", "\\r")
    return "\"$escaped\""
  }
}
