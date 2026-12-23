"""Describe a computation in Python.

.. code-block:: python

    from pathlib import Path
    from csci import Graph, quorum

    graph = Graph("squares", title="Sum of squares")
    square = graph.kernel("square", Path("square.wasm"))
    total = graph.kernel("total", Path("total.wasm"))

    parts = [graph.task(f"square-{n}", square, args=[n]) for n in range(10)]
    graph.task("total", total, files={f"in/{part.id}": part.stdout for part in parts}, verify=quorum(3))

``csci run graph.py`` executes it on your own machine; ``csci submit graph.py`` hands it to volunteers.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass
from numbers import Real
from pathlib import Path

from csci.canonical import digest_bytes
from csci.dag import Plan, plan
from csci.model import (
    BlobRef,
    CertificatePolicy,
    Checker,
    KernelInfo,
    Limits,
    Manifest,
    Node,
    OutputRef,
    QuorumPolicy,
)
from csci.runtime.abi import RUNTIME_ID


@dataclass(frozen=True)
class Kernel:
    """A WebAssembly program added to a graph."""

    name: str
    digest: str


@dataclass(frozen=True)
class Blob:
    """A file added to a graph once and used by many tasks."""

    digest: str


@dataclass(frozen=True)
class Output:
    """A file some task will produce."""

    node: str
    name: str


@dataclass(frozen=True)
class Task:
    """A node added to a graph."""

    id: str

    def out(self, path: str) -> Output:
        """The file the kernel writes to ``/out/<path>``."""
        return Output(self.id, "out/" + path.removeprefix("/").removeprefix("out/"))

    @property
    def stdout(self) -> Output:
        return Output(self.id, "stdout")


Policy = QuorumPolicy | CertificatePolicy
FileSource = Output | Blob | bytes | Path


def quorum(size: int = 2) -> QuorumPolicy:
    """Accept a result when ``size`` independent volunteers agree on it bit for bit."""
    return QuorumPolicy(quorum=size)


def _arguments(args: Iterable[object], whose: str) -> list[str]:
    """What the kernel gets as its arguments. A mistake here gives a wrong result and no error: C reads "None" as 0."""
    if isinstance(args, str):
        raise TypeError(f"the arguments of {whose} must be a list, not the text {args!r}")
    if isinstance(
        args, bytes | bytearray | Set | Mapping
    ):  # these would give numbers, any order, or half of what is there
        raise TypeError(f"the arguments of {whose} must be a list, not {type(args).__name__}")
    texts = []
    for arg in args:  # only once: it may be a generator
        if isinstance(arg, bool) or not isinstance(arg, str | Real):
            raise TypeError(f"an argument of {whose} must be text or a number, not {arg!r}")
        texts.append(str(arg))
    return texts


def _digest(kernel: object, whose: str) -> str:
    if not isinstance(kernel, Kernel):
        raise TypeError(f"the {whose} must be what graph.kernel(...) returned, not {kernel!r}")
    return kernel.digest


def certificate(
    checker: Kernel,
    *,
    outputs: Sequence[str],
    args: Sequence[str | int | float] = (),
    limits: Limits | None = None,
) -> CertificatePolicy:
    """Accept a result when the ``checker`` kernel validates it.

    ``outputs`` names what the checker examines, for example ``["out/fold.txt"]``. Only those outputs are accepted and
    can be used by other tasks: anything the checker does not look at, a volunteer could have made up.
    """
    spec = Checker(kernel=_digest(checker, "checker"), args=_arguments(args, "a checker"), limits=limits or Limits())
    return CertificatePolicy(checker=spec, outputs=sorted(set(outputs)))


class Graph:
    """Builds a :class:`~csci.model.Manifest` and collects the blobs it refers to."""

    def __init__(
        self,
        name: str,
        *,
        title: str | None = None,
        description: str = "",
        url: str | None = None,
        contact: str | None = None,
        license: str | None = None,
    ) -> None:
        self.name = name
        self.blobs: dict[str, bytes] = {}
        self._about = {
            "title": title or name,
            "description": description.strip(),
            "url": url,
            "contact": contact,
            "license": license,
        }
        self._kernels: dict[str, KernelInfo] = {}
        self._nodes: dict[str, Node] = {}

    def _add_blob(self, data: bytes) -> str:
        digest = digest_bytes(data)
        self.blobs[digest] = data
        return digest

    def kernel(self, name: str, wasm: Path | bytes, *, source: str | None = None) -> Kernel:
        """Add a WebAssembly module. ``source`` is a public link to its source code, shown to volunteers."""
        if name in self._kernels:
            raise ValueError(f"kernel {name!r} is already defined")
        digest = self._add_blob(wasm.read_bytes() if isinstance(wasm, Path) else wasm)
        self._kernels[name] = KernelInfo(digest=digest, source=source)
        return Kernel(name, digest)

    def blob(self, data: Path | bytes) -> Blob:
        """Add a file that several tasks share, so that it is read and hashed only once."""
        return Blob(self._add_blob(data.read_bytes() if isinstance(data, Path) else data))

    def task(
        self,
        id: str,
        kernel: Kernel,
        *,
        args: Sequence[str | int | float] = (),
        env: Mapping[str, str] | None = None,
        files: Mapping[str, FileSource] | None = None,
        limits: Limits | None = None,
        verify: Policy | None = None,
    ) -> Task:
        """Add a task.

        ``files`` maps guest paths such as ``"in/params.json"`` (the kernel opens ``/in/params.json``) to another task's
        output, a :class:`Blob`, a local :class:`~pathlib.Path`, or raw ``bytes``.
        """
        if id in self._nodes:
            raise ValueError(f"task {id!r} is already defined")
        sources: dict[str, BlobRef | OutputRef] = {}
        for path, source in (files or {}).items():
            guest_path = path.removeprefix("/")
            if guest_path in sources:
                raise ValueError(f"task {id!r} is given two files for {guest_path!r}")
            if isinstance(source, Output):
                if source.node not in self._nodes:
                    raise ValueError(f"task {id!r} reads from {source.node!r}, which is not in this graph")
                sources[guest_path] = OutputRef(node=source.node, output=source.name)
            elif isinstance(source, Blob):
                if source.digest not in self.blobs:
                    raise ValueError(f"file {path!r} of task {id!r} belongs to another graph")
                sources[guest_path] = BlobRef(blob=source.digest)
            elif isinstance(source, bytes | Path):
                data = source.read_bytes() if isinstance(source, Path) else source
                sources[guest_path] = BlobRef(blob=self._add_blob(data))
            else:
                raise TypeError(
                    f"file {path!r} of task {id!r} must be a task output, a pathlib.Path or bytes, "
                    f"not {type(source).__name__}"
                )
        self._nodes[id] = Node(
            id=id,
            kernel=_digest(kernel, f"kernel of task {id!r}"),
            args=_arguments(args, f"task {id!r}"),
            env=dict(env or {}),
            files=sources,
            limits=limits or Limits(),
            policy=verify or QuorumPolicy(),
        )
        return Task(id)

    def manifest(self) -> Manifest:
        if not self._nodes:
            raise ValueError(f"the graph {self.name!r} has no tasks")
        return Manifest(
            runtime=RUNTIME_ID,
            name=self.name,
            kernels=dict(self._kernels),
            nodes=list(self._nodes.values()),
            **self._about,  # type: ignore[arg-type]
        )

    def plan(self) -> Plan:
        """Validate the graph. Raises :class:`~csci.dag.GraphError` if it cannot run."""
        return plan(self.manifest())
