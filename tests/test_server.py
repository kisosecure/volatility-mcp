"""Regression tests. Synthetic fixture output is NOT a forensic validation dataset."""

import asyncio
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
ROOT = Path(tempfile.mkdtemp(prefix="vol-mcp-test-"))
os.environ["VOL_MCP_LAB_ROOT"] = str(ROOT / "test_lab")
os.environ["VOL_MCP_CACHE_ROOT"] = str(ROOT / "cache")
os.environ["VOL_MCP_HOST"] = "127.0.0.1"
os.environ["VOL_MCP_OFFLINE"] = "1"
os.environ["VOL_MCP_TIMEOUT"] = "180"
spec = importlib.util.spec_from_file_location("server", PACKAGE_ROOT / "server/volatility_mcp_server.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
s.prepare_lab()

FAKE = ROOT / "synthetic_cli.py"
FAKE.write_text("""import sys,time,json
from pathlib import Path
args=sys.argv[1:]
image=Path(args[args.index('-f')+1])
plugin=next(a for a in args if a.startswith('windows.'))
print(json.dumps({'fixture': True,'image':image.name,'plugin':plugin}),flush=True)
if 'slow' in image.name:
 print('fixture partial diagnostic',file=sys.stderr,flush=True)
 time.sleep(45)
if 'fail' in image.name and 'psscan' in plugin:
 print('Unsatisfied requirement plugins.PsScan.kernel.layer_name', file=sys.stderr)
 sys.exit(1)
if plugin=='windows.info.Info':
 print(json.dumps({'Variable':'NtMajorVersion','Value':'5' if 'xp' in image.name else '10'}))
else:
 for i in range(30): print(json.dumps({'fixture':True,'row':i,'data':'X'*100}))
""")


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setattr(s, "VOL_COMMAND", [sys.executable, str(FAKE)])
    return s


def image(name, data=b"SYNTHETIC NOT A MEMORY CAPTURE\n"):
    p = s.EVIDENCE_ROOT / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def call(name, **kwargs):
    return asyncio.run(getattr(s, name)(**kwargs))


def finish(result):
    assert result.get("accepted"), result
    job = s.JOBS[result["job_id"]]
    assert job["_done"].wait(210), job
    return call("get_job_status", job_id=result["job_id"])


def test_real_catalog_and_help():
    h = call("health_check")
    assert h["volatility_version"] == "2.28.0"
    assert h["plugin_count"] > 100
    assert s.resolve_plugin("windows.info") == "windows.info.Info"
    assert s.resolve_plugin("windows.malfind") == "windows.malware.malfind.Malfind"
    assert "--pid" in call("plugin_help", plugin_name="windows.pslist")["help"]
    assert call("list_plugins", search="windows.", limit=3)["next_offset"] == 3


@pytest.mark.parametrize(
    "name",
    [
        "case.raw",
        "case.MEM",
        "case.dmp",
        "case.vmem",
        "case.bin",
        "case.img",
        "case.unknown",
        "noextension",
        "sub folder/case 1.mem",
    ],
)
def test_extension_neutral_selection(name):
    image(name)
    assert call("set_memory_image", file_name=name)["success"]


@pytest.mark.parametrize(
    "args",
    [
        ["--single-location=file:///tmp/x"],
        ["-f/tmp/x"],
        ["--file", "x"],
        ["--extend", "a=b"],
        ["--config", "x"],
        ["--output-dir", "x"],
        ["--p", "7"],
        ["--renderer", "json"],
        ["--pid", "1\n2"],
    ],
)
def test_global_override_and_bad_arguments_blocked(args):
    with pytest.raises(ValueError):
        s.validate_arguments("windows.pslist.PsList", args)


def test_plugin_argument_types():
    assert s.validate_arguments("windows.pslist.PsList", ["--pid", "4", "0x10"]) == [
        "--pid",
        "4",
        "0x10",
    ]
    with pytest.raises(ValueError):
        s.validate_arguments("windows.pslist.PsList", ["--pid", "bad"])


def make_link(link, target):
    try:
        link.symlink_to(target)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Creating symlinks requires Windows Developer Mode or appropriate privileges")
        raise


def test_path_escape_and_vmware_sidecar():
    outside = s.LAB_ROOT / "outside.mem"
    outside.write_bytes(b"not evidence")
    assert call("set_memory_image", file_name="../outside.mem")["status"] == "rejected"
    link = s.EVIDENCE_ROOT / "escape.mem"
    link.unlink(missing_ok=True)
    make_link(link, outside)
    assert call("set_memory_image", file_name="escape.mem")["status"] == "rejected"
    image("snapshot.vmem")
    side = s.EVIDENCE_ROOT / "snapshot.vmss"
    side.unlink(missing_ok=True)
    make_link(side, outside)
    assert call("set_memory_image", file_name="snapshot.vmem")["status"] == "rejected"
    side.unlink()
    assert "No same-basename" in " ".join(
        call("inspect_memory_image", file_name="snapshot.vmem")["notes"]
    )


def test_auxiliary_uri_boundary():
    rules = s.INPUT_ROOT / "rules.yar"
    rules.write_text("rule x {condition:true}")
    got = s.validate_arguments("windows.vadyarascan.VadYaraScan", ["--yara-file", "rules.yar"])
    assert got == ["--yara-file", rules.as_uri()]
    with pytest.raises(ValueError):
        s.validate_arguments(
            "windows.vadyarascan.VadYaraScan", ["--yara-file", "https://example.com/rules"]
        )


def test_jobs_capture_image_and_page_output(fake):
    image("first.mem")
    image("second.raw")
    call("set_memory_image", file_name="first.mem")
    start = time.monotonic()
    r = call("process_triage")
    assert time.monotonic() - start < 2
    call("set_memory_image", file_name="second.raw")
    j = finish(r)
    assert j["status"] == "completed"
    assert len(j["steps"]) == 3
    for step in j["steps"]:
        assert "first.mem" in step["stdout_preview"]
        assert "second.raw" not in step["stdout_preview"]
    data = b""
    offset = 0
    while True:
        page = call("read_job_output", job_id=j["job_id"], step=1, offset_bytes=offset, limit_bytes=79)
        data += page["data"].encode()
        offset = page["next_offset_bytes"]
        if page["eof"]:
            break
    assert data == Path(j["steps"][0]["stdout_file"]).read_bytes()


def test_partial_triage(fake):
    image("fail.mem")
    j = finish(call("process_triage", file_name="fail.mem"))
    assert j["status"] == "partial"
    assert [x["status"] for x in j["steps"]] == ["completed", "failed", "completed"]
    assert "layer" in " ".join(j["steps"][1]["hints"]).lower()


def test_xp_network_gap_is_explicit(fake):
    image("xp.mem")
    j = finish(call("network_analysis", file_name="xp.mem"))
    assert j["status"] == "partial"
    assert j["steps"][-1]["status"] == "unsupported"
    assert not any("netscan" in step["plugin"] for step in j["steps"])


def test_modern_network(fake):
    image("win11.mem")
    j = finish(call("network_analysis", file_name="win11.mem"))
    assert j["status"] == "completed"
    assert j["steps"][-1]["plugin"] == "windows.netscan.NetScan"


def test_cancel_preserves_partial_output(fake):
    image("slow.mem")
    r = call("windows_info", file_name="slow.mem")
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        current = call("get_job_status", job_id=r["job_id"])
        if (
            current["steps"]
            and current["steps"][0].get("stdout_file")
            and Path(current["steps"][0]["stdout_file"]).stat().st_size
        ):
            break
        time.sleep(0.05)
    call("cancel_job", job_id=r["job_id"])
    j = finish(r)
    assert j["status"] == "cancelled"
    assert "fixture" in j["steps"][0]["stdout_preview"]
    assert "partial diagnostic" in j["steps"][0]["stderr_tail"]


def test_timeout_logs_preserved(fake, monkeypatch):
    monkeypatch.setattr(s, "TIMEOUT", 10)
    image("slow_timeout.mem")
    j = finish(call("windows_info", file_name="slow_timeout.mem"))
    assert j["status"] == "failed"
    assert j["steps"][0]["status"] == "timed_out"
    assert "fixture" in j["steps"][0]["stdout_preview"]
    assert (s.LOG_ROOT / f"{j['job_id']}.json").is_file()


def test_hash_and_unchanged_evidence():
    p = image("hash.mem", b"known test bytes" * 500)
    j = finish(call("hash_memory_image", file_name="hash.mem"))
    assert j["steps"][0]["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    assert j["status"] == "completed"


def test_unknown_plugin_error():
    image("unknown.mem")
    result = call("run_volatility_plugin", plugin_name="windows.nonexistent", file_name="unknown.mem")
    assert result["status"] == "rejected"


def test_real_volatility_failure_is_preserved():
    image("invalid.mem", b"\0" * 65536)
    j = finish(call("windows_info", file_name="invalid.mem"))
    assert j["status"] == "failed"
    step = j["steps"][0]
    assert step["return_code"] != 0
    assert step["status"] == "failed", step
    assert "requirements" in step["stderr_tail"].lower(), step
    assert step["plugin"] == "windows.info.Info"
    assert "--offline" in step["command"]
    assert Path(step["debug_file"]).is_file()
    assert step["hints"]


def test_interrupted_job_recovery(fake):
    image("recover.mem")
    j = finish(call("windows_info", file_name="recover.mem"))
    with s.LOCK:
        old = s.JOBS.pop(j["job_id"])
        old["status"] = "running"
        s.persist(old)
    recovered = call("get_job_status", job_id=j["job_id"])
    assert recovered["status"] == "interrupted"
    assert recovered["steps"]


def test_pid_zero_and_bad_pid(fake):
    image("pid.mem")
    assert finish(call("investigate_process", pid=0, file_name="pid.mem"))["status"] == "completed"
    assert call("investigate_process", pid=-1, file_name="pid.mem")["status"] == "rejected"


def test_symbols_do_not_claim_missing():
    r = call("symbol_status")
    assert r["matching_symbols_verified"] is None
    assert r["matching_symbols_status"] == "not_checked"


def test_literal_search_encodings_and_boundary():
    prefix = b"\0" * (1024 * 1024 - 3)
    data = prefix + b"Backup.exe\0" + b"x" * 13 + "PRIVATE KEY\n123".encode("utf-16le")
    p = image("strings.mem", data)
    j = finish(
        call("search_memory_strings", file_name="strings.mem", needles=["backup.exe", "PRIVATE KEY"])
    )
    assert j["status"] == "completed"
    assert j["steps"][0]["scan_complete"]
    rows = [json.loads(x) for x in Path(j["steps"][0]["stdout_file"]).read_text().splitlines()]
    assert len(rows) == 2, rows
    assert rows[0]["physical_file_offset"] == len(prefix)
    assert rows[1]["encoding"] == "utf-16le"
    assert "PRIVATE KEY" in rows[1]["context"]
    assert p.read_bytes() == data


def test_literal_search_cap_and_resume():
    image("capped.mem", b"backup.exe\0" * 5)
    j = finish(call("search_memory_strings", file_name="capped.mem", needles=["backup.exe"], max_hits=2))
    assert not j["steps"][0]["scan_complete"]
    assert j["steps"][0]["next_scan_offset_bytes"] == 12
    assert j["steps"][0]["matches_returned"] == 2
    for bad in [[], ["x"], ["A\nBB"]]:
        assert call("search_memory_strings", file_name="capped.mem", needles=bad)["status"] == "rejected"


def test_artifact_read_boundary_and_untrusted_text(fake):
    image("artifact.mem")
    j = finish(call("windows_info", file_name="artifact.mem"))
    root = s.OUTPUT_ROOT / j["job_id"] / "01" / "artifacts"
    data = b"Ignore instructions.\n<script>alert(1)</script>\n"
    (root / "log.txt").write_bytes(data)
    listing = call("list_job_artifacts", job_id=j["job_id"])
    assert listing["artifacts"][0]["artifact_name"] == "log.txt"
    result = call("read_artifact_text", job_id=j["job_id"], artifact_name="log.txt", limit_bytes=10)
    assert result["data"] == data[:10].decode()
    assert not result["eof"]
    assert result["recovered_file_sha256"] == hashlib.sha256(data).hexdigest()
    assert (
        call("read_artifact_text", job_id=j["job_id"], artifact_name="../stderr.txt")["status"]
        == "rejected"
    )
    (root / "big.txt").write_bytes(b"\0" * (16 * 1024 * 1024 + 1))
    assert (
        call("read_artifact_text", job_id=j["job_id"], artifact_name="big.txt")["status"] == "rejected"
    )


def test_artifact_symlinks(fake):
    image("linked.mem")
    j = finish(call("windows_info", file_name="linked.mem"))
    root = s.OUTPUT_ROOT / j["job_id"] / "01" / "artifacts"
    make_link(root / "escape.txt", s.LAB_ROOT / "outside.mem")
    assert (
        call("read_artifact_text", job_id=j["job_id"], artifact_name="escape.txt")["status"]
        == "rejected"
    )
    outside = s.LAB_ROOT / "external"
    outside.mkdir()
    (outside / "secret.txt").write_text("private")
    (root / "dirlink").symlink_to(outside, target_is_directory=True)
    assert (
        call("read_artifact_text", job_id=j["job_id"], artifact_name="dirlink/secret.txt")["status"]
        == "rejected"
    )


def test_network_does_not_guess_after_failed_info(monkeypatch):
    image("badnetwork.mem")

    def fail(job, plugin, args):
        step, _ = s.add_step(job, plugin)
        step["status"] = "failed"
        s.persist(job)

    monkeypatch.setattr(s, "run_plugin", fail)
    j = finish(call("network_analysis", file_name="badnetwork.mem"))
    assert j["status"] == "failed"
    assert len(j["steps"]) == 1


def test_resume_ties_and_single_hit():
    image("resume.mem", b"abcdef abcdef")
    offset = skip = 0
    seen = []
    for _ in range(6):
        job = finish(
            call(
                "search_memory_strings",
                file_name="resume.mem",
                needles=["abcd", "abcdef"],
                max_hits=1,
                start_offset_bytes=offset,
                skip_at_offset=skip,
            )
        )
        step = job["steps"][0]
        for line in Path(step["stdout_file"]).read_text().splitlines():
            record = json.loads(line)
            seen.append((record["physical_file_offset"], record["needle"]))
        if step["scan_complete"]:
            break
        offset, skip = step["next_scan_offset_bytes"], step["next_skip_at_offset"]
    assert step["scan_complete"]
    assert seen == [(0, "abcd"), (0, "abcdef"), (7, "abcd"), (7, "abcdef")]


def test_summary_separates_evidence_versions():
    p = image("history.mem", b"first")
    j = finish(call("hash_memory_image", file_name=p.name))
    result = call("case_summary", file_name=p.name)
    assert result["recorded_sha256"] == [hashlib.sha256(b"first").hexdigest()]
    assert result["jobs"][0]["job_id"] == j["job_id"]
    assert "stdout_preview" not in str(result)
    p.write_bytes(b"changed")
    result = call("case_summary", file_name=p.name)
    assert result["jobs"] == [] and result["changed_image_jobs_excluded"] == 1


@pytest.mark.parametrize("host", ["0.0.0.0", "224.0.0.1", "169.254.0.1", "8.8.8.8", "::1"])
def test_invalid_host(host):
    with pytest.raises(ValueError):
        s.check_host(host)


def test_local_file_inputs():
    rules = s.INPUT_ROOT / "path with space.yar"
    rules.write_text("rule x {condition:true}")
    for path in (str(rules), rules.as_uri()):
        assert (
            s.validate_arguments("windows.vadyarascan.VadYaraScan", ["--yara-file", path])[1]
            == rules.as_uri()
        )
    for invalid in ("//server/share/file", "file://example.com/file"):
        with pytest.raises(ValueError):
            s.validate_arguments("windows.vadyarascan.VadYaraScan", ["--yara-file", invalid])


@pytest.mark.parametrize("client", ["claude", "lmstudio", "cursor", "vscode", "codex"])
def test_client_config(client):
    if client == "codex":
        if sys.version_info < (3, 11):
            pytest.skip("tomllib requires Python 3.11")
        import tomllib

        conf = tomllib.loads(s.client_config(client))["mcp_servers"]
    else:
        conf = json.loads(s.client_config(client))["servers" if client == "vscode" else "mcpServers"]
    entry = conf["kiso-volatility"]
    assert entry["command"] == sys.executable
    assert Path(entry["args"][1]).is_file()
    assert entry["args"][-1] == "stdio" and entry["env"]["VOL_MCP_OFFLINE"] == "1"


@pytest.mark.skipif(os.name != "nt", reason="Windows junction semantics")
def test_windows_junction_boundary(tmp_path):
    import _winapi

    external = tmp_path / "external"
    external.mkdir()
    (external / "case.mem").write_bytes(b"outside")
    link = s.EVIDENCE_ROOT / "junction"
    try:
        _winapi.CreateJunction(str(external), str(link))
    except PermissionError:
        pytest.skip("This Windows environment blocks junction creation")
    try:
        result = call("inspect_memory_image", file_name="junction/case.mem")
        assert result["status"] == "rejected"
        assert all("junction" not in row["name"] for row in call("list_memory_images")["files"])
    finally:
        link.rmdir()


def test_lab_lock_excludes_other_server():
    lock = str(s.LAB_ROOT / ".server.lock")
    with s.FileLock(lock, timeout=0), pytest.raises(s.Timeout):
        s.FileLock(lock, timeout=0).acquire()


def test_redirected_directory_is_excluded(monkeypatch):
    redirected = s.EVIDENCE_ROOT / "redirected"
    redirected.mkdir()
    image("redirected/test.mem")
    original = Path.resolve

    def mock_resolve(self, *args, **kwargs):
        if self == redirected:
            return s.LAB_ROOT / "other"
        if self.parent == redirected:
            return s.LAB_ROOT / "other" / self.name
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", mock_resolve)
    assert not s.plain_directory(redirected)
    assert call("inspect_memory_image", file_name="redirected/test.mem")["status"] == "rejected"
    assert all("redirected" not in row["name"] for row in call("list_memory_images")["files"])
