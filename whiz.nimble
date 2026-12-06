# Package

version       = "0.1.0"
author        = "OpenPeeps"
description   = "A message queue library implementing ZMTP 3.0 in Nim"
license       = "MIT"
srcDir        = "src"


# Dependencies

requires "nim >= 2.4.0"
requires "powpow >= 0.2.7"
requires "nimcypher >= 0.4.0"
requires "buffalo >= 0.1.0"

task bench, "Run all benchmarks":
  exec "nim c -d:release -r bench/bench_zmtp.nim"

task benchMem, "Run memory benchmarks":
  exec "nim c -d:release -r bench/bench_mem.nim"

task benchVsZmq, "Run whiz vs ØMQ benchmarks (needs libzmq at runtime)":
  exec "nim c -d:release -r bench/bench_vs_zmq.nim"

task benchAsync, "Run async benchmarks":
  exec "nim c -d:release -r bench/bench_async.nim"
