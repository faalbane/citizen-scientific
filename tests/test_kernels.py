from __future__ import annotations

from pathlib import Path

import pytest

from csci.kernels import BuildError, build
from tests.conftest import run_wasm

pytest.importorskip("ziglang")
RUNTIME = Path(__file__).parents[1] / "src" / "csci" / "runtime"

OVERFLOW = """
#include <stdio.h>
#include <string.h>
static char precious[1 << 16];
static int dig(int depth) {
  volatile char hole[4096];
  memset((void *)hole, depth, sizeof hole);
  return depth ? dig(depth - 1) + hole[7] : 0;
}
int main(int argc, char **argv) {
  (void)argv;
  memset(precious, 42, sizeof precious);
  int result = dig(argc * 100000);
  for (unsigned i = 0; i < sizeof precious; i++) if (precious[i] != 42) return puts("data was overwritten"), 0;
  return result;
}
"""


def test_a_kernel_does_not_replace_its_source(tmp_path: Path) -> None:
    """``csci kernel build sieve.c -o sieve.c`` did, and there was no way back."""
    source = tmp_path / "sieve.c"
    source.write_text("int main(void) { return 0; }")
    with pytest.raises(BuildError, match="is one of the source files"):
        build([source], tmp_path / "." / "sieve.c")
    assert source.read_text() == "int main(void) { return 0; }"


def test_the_probe_is_built_from_the_source_next_to_it(tmp_path: Path) -> None:
    """Anybody can check that a published binary is what its source says."""
    output = tmp_path / "probe.wasm"
    assert build([RUNTIME / "probe.c"], output, ["-msimd128", "-DCSCI_UNCHECKED_ALLOC"]) == ""
    assert output.read_bytes() == (RUNTIME / "probe.wasm").read_bytes()


def test_builds_do_not_depend_on_where_they_happen(tmp_path: Path) -> None:
    results = []
    for directory in (tmp_path / "a", tmp_path / "deeply" / "nested" / "b"):
        directory.mkdir(parents=True)
        (directory / "kernel.c").write_text("#include <stdio.h>\nint main(void) { return puts(__FILE__) < 0; }\n")
        build([directory / "kernel.c"], directory / "kernel.wasm")
        results.append((directory / "kernel.wasm").read_bytes())
    assert results[0] == results[1]


def test_a_stack_overflow_traps_instead_of_corrupting_data(tmp_path: Path) -> None:
    (tmp_path / "overflow.c").write_text(OVERFLOW)
    build([tmp_path / "overflow.c"], tmp_path / "overflow.wasm")
    execution = run_wasm((tmp_path / "overflow.wasm").read_bytes())
    assert (execution.outcome.status, execution.outcome.reason) == ("failed", "trap:memory_out_of_bounds")


def test_a_failed_assertion_fails_the_task(tmp_path: Path) -> None:
    """The compiler leaves out every assert() when it optimises, so checkers written with them accepted anything."""
    source = tmp_path / "checker.c"
    source.write_text(
        "#include <assert.h>\n#include <stdio.h>\n"
        'int main(int argc, char **argv) { (void)argv; assert(argc == 1); return puts("accepted") < 0; }\n'
    )
    for flags, sound in (((), True), (("-O3",), True), (("-DNDEBUG",), False)):
        build([source], tmp_path / "checker.wasm", flags)
        checker = (tmp_path / "checker.wasm").read_bytes()
        assert run_wasm(checker).outputs["stdout"] == b"accepted\n"
        execution = run_wasm(checker, args=["a wrong result"])
        if sound:
            assert (execution.outcome.status, execution.outcome.reason) == ("failed", "trap:unreachable")
            assert b"Assertion failed: argc == 1" in execution.outputs["stderr"]
        else:
            assert execution.outcome.status == "ok", "whoever asks for it by name gets it"


@pytest.mark.parametrize("call", ["malloc(1 << 28)", "calloc(1 << 14, 1 << 14)", "realloc(malloc(8), 1 << 28)"])
def test_failed_allocations_stop_the_kernel_with_an_explanation(tmp_path: Path, call: str) -> None:
    source = f"""
    #define _GNU_SOURCE 1
    #include <stdio.h>
    #include <stdlib.h>
    #include <unistd.h>
    int main(void) {{
      volatile char *block = {call};
      if (block) block[100] = 1;
      return puts(block ? "fine" : "null") < 0;
    }}
    """
    (tmp_path / "hungry.c").write_text(source)
    build([tmp_path / "hungry.c"], tmp_path / "hungry.wasm")
    hungry = (tmp_path / "hungry.wasm").read_bytes()
    assert run_wasm(hungry, memory_bytes=2**30).outputs["stdout"] == b"fine\n"
    execution = run_wasm(hungry, memory_bytes=2**24)
    assert execution.outcome.reason == "trap:unreachable"
    assert b"raise the task's memory limit" in execution.outputs["stderr"]
    build([tmp_path / "hungry.c"], tmp_path / "hungry.wasm", ["-DCSCI_UNCHECKED_ALLOC"])
    assert run_wasm((tmp_path / "hungry.wasm").read_bytes(), memory_bytes=2**24).outputs["stdout"] == b"null\n"


def test_warnings_are_passed_on_but_do_not_stop_the_build(tmp_path: Path) -> None:
    (tmp_path / "sloppy.c").write_text("int main(int argc, char **argv) { return 0; }")
    assert "unused parameter 'argc'" in build([tmp_path / "sloppy.c"], tmp_path / "sloppy.wasm")
    assert run_wasm((tmp_path / "sloppy.wasm").read_bytes()).outcome.status == "ok"


def test_errors_are_explained(tmp_path: Path) -> None:
    (tmp_path / "broken.c").write_text("int main(void) { return x; }")
    with pytest.raises(BuildError, match="use of undeclared identifier 'x'"):
        build([tmp_path / "broken.c"], tmp_path / "broken.wasm")
    with pytest.raises(BuildError, match="no source files"):
        build([], tmp_path / "x.wasm")
    with pytest.raises(BuildError, match=r"typo\.c does not exist"):
        build([tmp_path / "broken.c", tmp_path / "typo.c"], tmp_path / "x.wasm")
    (tmp_path / "sub").mkdir()
    for name in ("sub/a.c", "b.c"):
        (tmp_path / name).touch()
    with pytest.raises(BuildError, match="in or below"):
        build([tmp_path / "sub" / "a.c", tmp_path / "b.c"], tmp_path / "x.wasm")
