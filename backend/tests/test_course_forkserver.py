"""The course fork server must keep one-shot isolation: limits, deadline, no shared parser state."""
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from aegisav import course_forkserver as fork

HANDLERS = """
import os, resource, sys, time
from aegisav.course_forkserver import serve
state = []
def handle(data):
    state.append(1)
    if data == b"sleep": time.sleep(30)
    if data == b"crash": os.kill(os.getpid(), 9)
    if data == b"forge": os.write(1, b"\\0" * 64); print("noise", flush=True)
    if data == b"huge": return "x" * 20000
    if data == b"raise": raise ValueError
    return {"size": len(data), "pid": os.getpid(), "calls": len(state)}
serve(handle)
"""


@pytest.fixture
def server(tmp_path):
    if sys.platform != "linux":
        pytest.skip("Linux fork server")
    script = tmp_path / "handlers.py"
    script.write_text(HANDLERS)
    item = fork.ForkServer()
    item.command = [sys.executable, "-B", str(script)]
    yield item
    item.close()


def test_children_are_disposable_and_cannot_corrupt_replies(server):
    import json
    first = json.loads(server.request(b"a" * 300000, 5)[1])
    assert server.request(b"forge", 5)[0] == fork.OK
    for bad in (b"crash", b"huge", b"raise"):
        assert server.request(bad, 5) == (fork.FAILED, b"")
    last = json.loads(server.request(b"", 5)[1])
    assert first["size"] == 300000 and last["size"] == 0
    assert first["pid"] != last["pid"] and last["calls"] == 1


def test_deadline_kills_only_the_child(server):
    server.request(b"x", 5)
    process = server.process
    started = time.monotonic()
    assert server.request(b"sleep", .3) == (fork.TIMEOUT, b"")
    assert time.monotonic() - started < 3
    assert server.process is process and server.request(b"x", 5)[0] == fork.OK


def test_server_restarts_after_exit(server):
    server.request(b"x", 5)
    server.process.kill()
    server.process.wait()
    assert server.request(b"x", 5)[0] == fork.OK


def test_engine_maps_worker_failures(monkeypatch, tmp_path, pe_bytes):
    engine = fork.CourseML(tmp_path)
    assert engine.scan(pe_bytes)["status"] == "unavailable" and engine.pool is None
    engine.ready = True
    monkeypatch.setattr(engine, "verify_assets", lambda: None)
    outcomes = iter([(fork.TIMEOUT, b""), (fork.FAILED, b""),
                     (fork.OK, b'{"status":"no_match","reason":"r","score":0.1}')])
    class Pool:
        def request(self, data, seconds):
            return next(outcomes)
    engine.pool = Pool()
    assert [engine.scan(pe_bytes)["status"] for _ in range(3)] == ["timeout", "error", "no_match"]
