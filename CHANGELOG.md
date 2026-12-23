# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Until 1.0, minor versions may change the
protocol. Any version may change the runtime id, which means that hubs and volunteers must upgrade together.

## [0.1.0] - 2026-12-23

First release.

* Deterministic WebAssembly runtime `csci-wasi-1+wasmtime-51.0.0`, with Landlock and seccomp around it on Linux.
* Python SDK for describing computations as graphs; kernels in C, Rust, Go or plain Python.
* Hub: scheduling, quorums, certificates with checker programs, referee and audits, retractions, public append-only log,
  dashboard.
* Volunteer harness with resource limits, which also watches the hub's log.
* `csci verify`: independent check of a finished computation from a single file.
* Four example projects with independently known results.
