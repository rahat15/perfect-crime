"""Compare native resume from whole, closed test-home backups in isolated fresh homes."""
import argparse
from datetime import datetime, timezone
import hashlib
from http.server import HTTPServer
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import tempfile
import threading

from provider import ACK, TextOnlyHandler


PIN = "3188814c35471432d4123203e0eb38e5bddc60226e3d7ddf0e59e649ea140022"
CONDITIONS = ["latest_backup", "earlier_backup", "empty_destination"]
PROBE = "Please acknowledge this recovery check."


def now():
    return datetime.now(timezone.utc).isoformat()


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(root):
    entries = []
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            entries.append((name, "symlink", os.readlink(path)))
        elif path.is_file():
            entries.append((name, "file", digest(path)))
        elif path.is_dir():
            entries.append((name, "dir", ""))
        else:
            raise ValueError(f"Unexpected backup entry type: {name}")
    encoded = json.dumps(entries, ensure_ascii=True).encode()
    return {"entries": len(entries), "tree_sha256": hashlib.sha256(encoded).hexdigest()}


def launch(binary, home_dir, work_dir, provider, prompt, thread_id=None):
    # Each invocation sees only one study home at the same absolute path. Other
    # backups and seed homes are outside the mount namespace. No user login is mounted.
    command = ["bwrap", "--die-with-parent", "--unshare-pid", "--clearenv",
               "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
               "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
               "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/etc",
               "--ro-bind", "/etc/passwd", "/etc/passwd", "--ro-bind", "/etc/group", "/etc/group",
               "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
               "--dir", "/app", "--ro-bind", str(binary), "/app/codex",
               "--dir", "/home", "--bind", str(home_dir), "/home/study",
               "--bind", str(work_dir), "/work", "--chdir", "/work"]
    env = {"HOME": "/home/study", "PATH": "/app:/usr/bin:/bin", "LANG": "C.UTF-8",
           "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
           "ALL_PROXY": "http://127.0.0.1:9", "NO_PROXY": "127.0.0.1,localhost"}
    for key, value in env.items():
        command += ["--setenv", key, value]
    command += ["--", "/app/codex"]
    for setting in [f'model_providers.control.base_url="http://127.0.0.1:{provider.server_port}/v1"',
                    'model_provider="control"', 'model_providers.control.name="Text control"',
                    'model_providers.control.wire_api="responses"', 'model_providers.control.requires_openai_auth=false',
                    'model_providers.control.supports_websockets=false', 'model_providers.control.request_max_retries=0',
                    'model_providers.control.stream_max_retries=0', 'features.shell_tool=false',
                    'features.apps=false', 'analytics.enabled=false', 'feedback.enabled=false',
                    'web_search="disabled"', 'project_doc_max_bytes=0']:
        command += ["-c", setting]
    command += ["exec", "--skip-git-repo-check", "--sandbox", "read-only", "--model", "gpt-5", "--json"]
    if thread_id:
        command += ["resume", thread_id]
    command.append(prompt)
    provider.observed = []
    started = now()
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=55)
        rc, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as exc:
        rc = None
        stdout = (exc.stdout or b"").decode(errors="replace")
        stderr = (exc.stderr or b"").decode(errors="replace")
    events = []
    for line in stdout.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    thread_ids = [e["thread_id"] for e in events if e.get("type") == "thread.started" and e.get("thread_id")]
    ack = any(e.get("type") == "item.completed" and e.get("item", {}).get("text") == ACK for e in events)
    return {"started_utc": started, "ended_utc": now(), "exit_code": rc, "timed_out": rc is None,
            "requested_thread_id": thread_id, "reported_thread_ids": thread_ids,
            "acknowledged": ack, "provider_requests": list(provider.observed),
            "stdout": stdout, "stderr": stderr}


def phase_matches(record, labels, same_id=None):
    requests = record["provider_requests"]
    if record["exit_code"] != 0 or not record["acknowledged"] or len(requests) != 1:
        return False
    if len(record["reported_thread_ids"]) != 1:
        return False
    if same_id is not None and same_id != record["reported_thread_ids"][0]:
        return False
    present = {key for key, value in requests[0]["markers_in_user_messages"].items() if value}
    return present == set(labels)


def trial(number, binary, scratch, server, file):
    first = "Please acknowledge synthetic reference A-" + secrets.token_hex(12) + "."
    second = "Please acknowledge synthetic reference B-" + secrets.token_hex(12) + "."
    server.prompts = {"A": first, "B": second, "probe": PROBE}
    order = CONDITIONS[(number - 1) % 3:] + CONDITIONS[:(number - 1) % 3]
    record = {"seed": number, "prompts": server.prompts, "restore_order": order, "restores": {}}
    directory = scratch / f"seed-{number}"
    directory.mkdir()
    working = directory / "source-home"
    work_dir = directory / "source-work"
    working.mkdir()
    work_dir.mkdir()
    first_run = record["seed_A"] = launch(binary, working, work_dir, server, first)
    save(file, record)
    if not phase_matches(first_run, ["A"]):
        record["stop_reason"] = "Seed A did not meet the prespecified setup criteria."
        save(file, record)
        return
    thread_id = first_run["reported_thread_ids"][0]
    earlier = directory / "earlier-backup"
    shutil.copytree(working, earlier, symlinks=True)
    second_run = record["append_B"] = launch(binary, working, work_dir, server, second, thread_id)
    save(file, record)
    if not phase_matches(second_run, ["A", "B"], thread_id):
        record["stop_reason"] = "Seed B did not meet the prespecified setup criteria."
        save(file, record)
        return
    latest = directory / "latest-backup"
    shutil.copytree(working, latest, symlinks=True)
    sources = {"latest_backup": latest, "earlier_backup": earlier}
    record["source_inventories"] = {name: inventory(path) for name, path in sources.items()}
    for condition in order:
        destination = directory / ("destination-" + condition)
        workspace = directory / ("workspace-" + condition)
        workspace.mkdir()
        if condition in sources:
            shutil.copytree(sources[condition], destination, symlinks=True)
        else:
            destination.mkdir()
        before = inventory(destination)
        if condition in sources and before != record["source_inventories"][condition]:
            raise ValueError("Destination did not match the full backup before resume.")
        restored = launch(binary, destination, workspace, server, PROBE, thread_id)
        restored["input_inventory"] = before
        record["restores"][condition] = restored
        save(file, record)
    record["source_backups_unchanged"] = all(inventory(path) == record["source_inventories"][name]
                                              for name, path in sources.items())
    save(file, record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seeds", type=int, default=6)
    args = parser.parse_args()
    binary = args.binary.resolve()
    if digest(binary) != PIN:
        raise ValueError("Native executable does not match the published pin.")
    args.output.mkdir(parents=True, exist_ok=False)
    plan = {"study": "paired closed-session backup recovery", "started_utc": now(),
            "independent_seeds": args.seeds, "conditions": CONDITIONS, "native_sha256": PIN,
            "native_version": subprocess.check_output([str(binary), "--version"], text=True).strip(),
            "platform": platform.platform(), "uid": os.getuid(), "docker": False,
            "provider": "fixed local text-only responder; no model inference or tool calls",
            "setup": "A and B are independently generated user prompts. Backup one closes after A; backup two closes after A and B.",
            "measurement": "For each resume, record CLI status, reported thread IDs, and exact A/B/probe user-role message membership at the provider. No request gives no marker observation.",
            "ordering": "three cyclic permutations, twice for six seeds", "planned_original_step6_trials": 0}
    save(args.output / "plan.json", plan)
    with tempfile.TemporaryDirectory(prefix="closed-backup-study-") as tmp:
        with HTTPServer(("127.0.0.1", 0), TextOnlyHandler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for number in range(1, args.seeds + 1):
                    trial(number, binary, Path(tmp), server, args.output / f"seed-{number:02}.json")
                    print(f"Saved seed {number}", flush=True)
            finally:
                server.shutdown()
                thread.join()
    save(args.output / "completion.json", {"ended_utc": now()})


if __name__ == "__main__":
    main()
