"""Holds every binding's README Quickstart to code that runs: the Python block itself, and the C,
Rust and Mojo blocks to the programs their own suites build.

Covers:
    - Every Python block of `python/README.md` runs verbatim, in order, in one namespace and a
      temporary working directory.
    - `c/README.md` equals `examples/hello.c` without its file header; CI builds and links that file.
    - The UCall column of the root `README.md` Quickstart serves `/sum` on a free loopback port and
      answers 42 for 19 and 23.
    - `rust/README.md` equals the crate example in `rust/lib.rs` without its `//! ` prefixes and the
      hidden `# Ok::<(), ucall::Error>(())` line, so `cargo test --doc` runs it.
    - `mojo/README.md` equals the `Quickstart` region of `mojo/test.mojo` without the README's
      imports, which the test file has at its top, the docstrings the test file adds, and
      `test_readme_quickstart` named `main` back.

Run:
    python -m pytest test/readme.py -v

File: test/readme.py
Author: Ash Vardanian
Date: November 16, 2026
"""

import concurrent.futures
import pathlib
import re

import pytest

ROOT: pathlib.Path = pathlib.Path(__file__).resolve().parent.parent
"""The repository checkout the READMEs and mirrors are read from."""


def quickstart(binding: str, language: str) -> str:
    """The first fenced `language` block under the `## Quickstart` heading of `binding/README.md`."""
    text = (ROOT / binding / "README.md").read_text()
    section = text.split("\n## Quickstart\n", 1)[1].split("\n## ", 1)[0]
    return section.split(f"```{language}\n", 1)[1].split("\n```", 1)[0]


BLOCKS: list[str] = re.findall(r"```python\n(.*?)```", (ROOT / "python" / "README.md").read_text(), re.S)
"""Every fenced Python block of the Python README, in order."""


def test_readme_blocks_run_in_order(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    """Every Python block of the Python README runs as written, in order, in one namespace of its own.

    Blocks needing what this machine lacks are passed over: the `/srv/videos` directory, and the server
    publishing `dataset.bin` that the streamed download fragment talks to.
    """
    monkeypatch.chdir(tmp_path)
    namespace = {"__name__": "__readme__"}
    for block in BLOCKS:
        lacking = ("/srv/videos" in block and not pathlib.Path("/srv/videos").is_dir()) or "dataset.bin" in block
        if lacking:
            continue
        exec(compile(block, "python/README.md", "exec"), namespace)


def test_readme_c_mirror():
    """The C README's Quickstart is `examples/hello.c` without its file header."""
    source = (ROOT / "examples" / "hello.c").read_text()
    assert source.startswith("/**")
    program = source.split("*/\n", 1)[1]
    assert quickstart("c", "c") == program.strip("\n")


def test_readme_root_quickstart():
    """The UCall column of the root Quickstart answers `/sum`, bound to a free loopback port in place
    of the default 8545 and polled from a pool in place of `server.run()`."""
    import ucall

    section = (ROOT / "README.md").read_text().split("\n## Quickstart\n", 1)[1].split("\n## ", 1)[0]
    column = re.findall(r"```python\n(.*?)```", section, re.S)[1]
    assert "ucall.Server()" in column
    assert column.rstrip().endswith("server.run()")
    program = column.replace("ucall.Server()", "ucall.Server(ucall.Interface('127.0.0.1:0'))")
    program = program.rstrip().removesuffix("server.run()")
    namespace = {"__name__": "__readme__"}
    exec(compile(program, "README.md", "exec"), namespace)
    server = namespace["server"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:
        polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]
        client = ucall.Client(max_concurrent_connections=1)
        response = client.get(f"http://{server.addresses[0]}/sum?a=19&b=23")
        server.stop()
    assert all(not future.exception() for future in polling)
    assert bytes(response.body) == b"42"


def test_readme_rust_mirror():
    """The Rust README's Quickstart is the crate example of `rust/lib.rs` without its hidden lines."""
    source = (ROOT / "rust" / "lib.rs").read_text()
    lines = [line.removeprefix("//!").removeprefix(" ") for line in source.splitlines() if line.startswith("//!")]
    example = "\n".join(lines).split("```\n", 1)[1].split("\n```", 1)[0]
    visible = [line for line in example.splitlines() if not line.startswith("# ")]
    assert quickstart("rust", "rust") == "\n".join(visible)


def test_readme_mojo_mirror():
    """The Mojo README's Quickstart is the `Quickstart` region of `mojo/test.mojo`, its test named `main` back."""
    source = (ROOT / "mojo" / "test.mojo").read_text()
    region = source.split("# region Quickstart\n", 1)[1].split("# endregion Quickstart", 1)[0]
    region = re.sub(r'\n    """.*?"""', "", region, flags=re.DOTALL)
    region = region.replace("def test_readme_quickstart() raises:", "def main() raises:")
    block = quickstart("mojo", "mojo")
    imports, program = block.split("\n\n\n", 1)
    assert all(line.startswith("from ") or not line for line in imports.splitlines())
    assert program == region.strip("\n")
