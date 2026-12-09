"""Run a command, pass its output through to the terminal, and record everything."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from ..workspace import Workspace
from .hooks import prepare


@dataclass
class RunResult:
    capture_id: int
    exit_code: int
    artifact_ids: list[int]
    notes: list[str]


def _tee(src: BinaryIO, sinks: list[BinaryIO]) -> None:
    for chunk in iter(lambda: src.read1(65536), b""):  # type: ignore[attr-defined]
        for sink in sinks:
            try:
                sink.write(chunk)
                sink.flush()
            except (BrokenPipeError, ValueError):
                pass


def run(
    ws: Workspace,
    argv: list[str],
    *,
    note: str | None = None,
    echo: bool = True,
    announce=None,
) -> RunResult:
    """Execute ``argv`` and capture stdout/stderr plus any tool output files.

    stdin is inherited, so tools that prompt still work. The child does not
    get a TTY on stdout/stderr, so some tools drop colours or progress bars.
    """
    if not argv:
        raise ValueError("empty command")

    capture_id = ws.store.start_capture("run", argv=argv, cwd=os.getcwd(), note=note)
    outdir = ws.capture_dir(capture_id)
    prepared = prepare(argv, outdir)

    # Record what actually runs, not what was typed.
    with ws.store.conn:
        ws.store.conn.execute(
            "UPDATE captures SET argv = ?, tool = ? WHERE id = ?",
            (json.dumps(prepared.argv), prepared.tool, capture_id),
        )
    if announce:
        for n in prepared.notes:
            announce(n)

    stdout_path = outdir / "stdout.txt"
    stderr_path = outdir / "stderr.txt"
    exit_code = 127
    with stdout_path.open("wb") as out_f, stderr_path.open("wb") as err_f:
        try:
            proc = subprocess.Popen(
                prepared.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
        except FileNotFoundError:
            err_f.write(f"cf: command not found: {prepared.argv[0]}\n".encode())
        else:
            out_sinks: list[BinaryIO] = [out_f]
            err_sinks: list[BinaryIO] = [err_f]
            if echo:
                out_sinks.append(sys.stdout.buffer)
                err_sinks.append(sys.stderr.buffer)
            threads = [
                threading.Thread(target=_tee, args=(proc.stdout, out_sinks), daemon=True),
                threading.Thread(target=_tee, args=(proc.stderr, err_sinks), daemon=True),
            ]
            for t in threads:
                t.start()
            try:
                exit_code = proc.wait()
            except KeyboardInterrupt:
                # The child got the same SIGINT; wait for it to wind down.
                exit_code = proc.wait()
            for t in threads:
                t.join()

    artifact_ids = [
        ws.register_file(capture_id, stdout_path, "stdout"),
        ws.register_file(capture_id, stderr_path, "stderr"),
    ]
    for f in prepared.expected_files:
        if f.is_file():
            artifact_ids.append(ws.register_file(capture_id, f, "output-file"))
    ws.store.finish_capture(capture_id, exit_code)
    return RunResult(capture_id, exit_code, artifact_ids, prepared.notes)

