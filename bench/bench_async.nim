## bench/bench_async.nim — Asyncdispatch API benchmarks for whiz.
##
## Same scenarios as the sync suite (bench_zmtp.nim, TCP only) but driven
## through the async API: `runAsync` pumps the loop in the background while
## the bench awaits each message. Floods burst sends synchronously (sends
## are nonblocking even in async code) and await each receive, so the
## per-message Future cost is included in the totals.
##
## Cooperative pump note: `runAsync` uses `poll(0)` + `sleepAsync(1)`, so
## each await can wait up to ~1ms for the next pump turn. Lockstep and
## per-message awaits therefore cost more than the blocking sync `run()`
## loop, which wakes immediately in `poll`. Batch consumers that await a
## single completion for N messages close most of the gap; per-message
## awaits pay the quantization on every message. N is smaller than the
## sync suite (1000 lockstep, 2000 floods) to keep runtimes reasonable;
## throughput/s normalizes across N.
##
## Run: nim c -d:release -r bench/bench_async.nim

import whiz/pair
import whiz/pubsub
import whiz/reqrep
import whiz/pushpull
import whiz/asyncutil
import std/[monotimes, strformat, math, algorithm, strutils, asyncdispatch]

var nextPort = 32000
proc allocPort: int = result = nextPort; inc nextPort

proc monoNs(): int64 {.inline.} =
  getMonoTime().ticks

const WatchdogMs = 30_000
const RecvTimeoutMs = 10_000

type BenchRow = object
  label: string
  n: int
  size: int
  totalNs: int64
  perMsgNs: seq[int64]

var allRows: seq[BenchRow]

proc perMsgStats(ns: openArray[int64]): string =
  let n = ns.len
  if n == 0: return " - | - | - | - | - | - | -"
  let sorted = ns.sorted()
  proc p(pct: float): int64 =
    sorted[int(pct / 100.0 * (n - 1).float)]
  let minNs = sorted[0]
  let p50ns = p(50)
  let p75ns = p(75)
  let p90ns = p(90)
  let p99ns = p(99)
  let meanNs = sorted.sum div n
  var variance = 0.0
  for v in sorted:
    variance += ((v - meanNs).float^2)
  variance /= n.float
  let stddevNs = sqrt(variance).int64
  &"{minNs.float/1000:.1f} | {p50ns.float/1000:.1f} | {p75ns.float/1000:.1f} | {p90ns.float/1000:.1f} | {p99ns.float/1000:.1f} | {meanNs.float/1000:.1f} | {stddevNs.float/1000:.1f}"

proc renderTable(): string =
  var lines: seq[string]
  lines.add "| benchmark | n | size | total(μs) | throughput/s | min(μs) | p50(μs) | p75(μs) | p90(μs) | p99(μs) | avg(μs) | σ(μs) |"
  lines.add "|---|---|---|---|---|---|---|---|---|---|---|---|"
  for r in allRows:
    let tUs = r.totalNs div 1000
    let throughput = if r.totalNs > 0: int64(r.n.float / (r.totalNs.float / 1_000_000_000.0)) else: 0
    lines.add &"| {r.label} | {r.n} | {r.size} | {tUs} | {throughput} | {perMsgStats(r.perMsgNs)} |"
  lines.join("\n")

proc benchPairLatencyAsync() {.async.} =
  const N = 1000
  const Payload = "A"
  let port = allocPort()
  let srv = newPairSocket()
  srv.`bind`("127.0.0.1", port)
  let cli = newPairSocket(srv.getLoop())
  asyncCheck srv.runAsync()
  cli.connect("127.0.0.1", port)
  await sleepAsync(300)
  var perMsg: seq[int64]
  let t0 = monoNs()
  var ok = true
  try:
    for _ in 0 ..< N:
      let tSend = monoNs()
      doAssert cli.send(Payload)
      let got = await srv.recvAsync(RecvTimeoutMs)
      doAssert got == Payload
      doAssert srv.send(Payload)
      let back = await cli.recvAsync(RecvTimeoutMs)
      doAssert back == Payload
      perMsg.add(monoNs() - tSend)
  except CatchableError as e:
    echo "async_pair_latency: incomplete (", perMsg.len, "/", N, "): ", e.msg
    ok = false
  let elapsed = monoNs() - t0
  if ok:
    allRows.add BenchRow(label: "async_pair_latency", n: N,
      size: Payload.len, totalNs: elapsed, perMsgNs: perMsg)
  srv.stop()
  await sleepAsync(30)
  cli.close()
  srv.close()

proc benchPairThroughputAsync() {.async.} =
  const N = 2000
  const PayloadLen = 512
  var payload = newString(PayloadLen)
  for i in 0 ..< PayloadLen: payload[i] = byte((i and 0x7F) + 32).char
  let port = allocPort()
  let srv = newPairSocket()
  srv.`bind`("127.0.0.1", port)
  let cli = newPairSocket(srv.getLoop())
  asyncCheck srv.runAsync()
  cli.connect("127.0.0.1", port)
  await sleepAsync(300)
  # Pre-register every waiter BEFORE bursting: async recv is rendezvous, not
  # buffered. A message that arrives with no waiter pending goes only to
  # onMessage (nil here) and is lost. Registering all N upfront pairs each
  # arrival with a waiter in order.
  var futs: seq[Future[string]]
  for _ in 0 ..< N:
    futs.add(srv.recvAsync(RecvTimeoutMs))
  let t0 = monoNs()
  for _ in 0 ..< N:
    doAssert cli.send(payload)
  var recvTs: seq[int64]
  var ok = true
  try:
    for f in futs:
      discard await f
      recvTs.add(monoNs())
  except CatchableError as e:
    echo "async_pair_throughput: incomplete (", recvTs.len, "/", N, "): ", e.msg
    ok = false
  let elapsed = monoNs() - t0
  if ok:
    var deltas: seq[int64]
    for i in 1 ..< recvTs.len:
      deltas.add(recvTs[i] - recvTs[i-1])
    allRows.add BenchRow(label: "async_pair_throughput", n: N,
      size: PayloadLen, totalNs: elapsed, perMsgNs: deltas)
  srv.stop()
  await sleepAsync(30)
  cli.close()
  srv.close()

proc benchReqrepAsync() {.async.} =
  const N = 1000
  const PayloadLen = 128
  var payload = newString(PayloadLen)
  for i in 0 ..< PayloadLen: payload[i] = byte((i and 0x7F) + 32).char
  let port = allocPort()
  let rep = newRepSocket()
  rep.`bind`("127.0.0.1", port)
  let req = newReqSocket(rep.getLoop())
  asyncCheck rep.runAsync()
  req.connect("127.0.0.1", port)
  await sleepAsync(300)
  var perMsg: seq[int64]
  let t0 = monoNs()
  var ok = true
  try:
    for _ in 0 ..< N:
      let tSend = monoNs()
      let reqFut = req.requestAsync(payload, RecvTimeoutMs)
      let r = await rep.recvRequestAsync(RecvTimeoutMs)
      doAssert r == payload
      doAssert rep.send(payload)
      let reply = await reqFut
      doAssert reply == payload
      perMsg.add(monoNs() - tSend)
  except CatchableError as e:
    echo "async_reqrep: incomplete (", perMsg.len, "/", N, "): ", e.msg
    ok = false
  let elapsed = monoNs() - t0
  if ok:
    allRows.add BenchRow(label: "async_reqrep", n: N,
      size: PayloadLen, totalNs: elapsed, perMsgNs: perMsg)
  rep.stop()
  await sleepAsync(30)
  req.close()
  rep.close()

proc benchPushpullAsync() {.async.} =
  const N = 2000
  const PayloadLen = 128
  var payload = newString(PayloadLen)
  for i in 0 ..< PayloadLen: payload[i] = byte((i and 0x7F) + 32).char
  let port = allocPort()
  let pull = newPullSocket()
  pull.`bind`("127.0.0.1", port)
  let push = newPushSocket(pull.getLoop())
  asyncCheck pull.runAsync()
  push.connect("127.0.0.1", port)
  await sleepAsync(300)
  # Pre-register waiters before the burst (rendezvous semantics, see above).
  var futs: seq[Future[string]]
  for _ in 0 ..< N:
    futs.add(pull.recvAsync(RecvTimeoutMs))
  let t0 = monoNs()
  for _ in 0 ..< N:
    doAssert push.send(payload)
  var recvTs: seq[int64]
  var ok = true
  try:
    for f in futs:
      discard await f
      recvTs.add(monoNs())
  except CatchableError as e:
    echo "async_pushpull_1worker: incomplete (", recvTs.len, "/", N, "): ", e.msg
    ok = false
  let elapsed = monoNs() - t0
  if ok:
    var deltas: seq[int64]
    for i in 1 ..< recvTs.len:
      deltas.add(recvTs[i] - recvTs[i-1])
    allRows.add BenchRow(label: "async_pushpull_1worker", n: N,
      size: PayloadLen, totalNs: elapsed, perMsgNs: deltas)
  pull.stop()
  await sleepAsync(30)
  push.close()
  pull.close()

proc benchPairThroughputBatchAsync() {.async.} =
  ## Same flood but with ONE await for the whole burst: onMessage counts and
  ## a single Future settles on the Nth message. Shows the cost of the pump
  ## alone, without per-message Future allocation and dispatch.
  const N = 10000
  const PayloadLen = 512
  var payload = newString(PayloadLen)
  for i in 0 ..< PayloadLen: payload[i] = byte((i and 0x7F) + 32).char
  let port = allocPort()
  let srv = newPairSocket()
  srv.`bind`("127.0.0.1", port)
  let cli = newPairSocket(srv.getLoop())
  asyncCheck srv.runAsync()
  cli.connect("127.0.0.1", port)
  await sleepAsync(300)
  let done = newFuture[void]()
  var received = 0
  var recvTs: seq[int64]
  srv.onMessage = proc(data: openArray[byte]) {.closure.} =
    recvTs.add(monoNs())
    inc received
    if received >= N and not done.finished:
      done.complete()
  let t0 = monoNs()
  for _ in 0 ..< N:
    doAssert cli.send(payload)
  var ok = true
  if not await withTimeout(done, RecvTimeoutMs):
    echo "async_pair_throughput_batch: incomplete (", received, "/", N, ")"
    ok = false
  let elapsed = monoNs() - t0
  if ok:
    var deltas: seq[int64]
    for i in 1 ..< recvTs.len:
      deltas.add(recvTs[i] - recvTs[i-1])
    allRows.add BenchRow(label: "async_pair_throughput_batch", n: N,
      size: PayloadLen, totalNs: elapsed, perMsgNs: deltas)
  srv.stop()
  await sleepAsync(30)
  cli.close()
  srv.close()

proc benchPubsubAsync() {.async.} =
  const N = 2000
  const PayloadLen = 512
  var payload = newString(PayloadLen)
  for i in 0 ..< PayloadLen: payload[i] = byte((i and 0x7F) + 32).char
  let port = allocPort()
  let pub = newPubSocket()
  pub.`bind`("127.0.0.1", port)
  let sub = newSubSocket(pub.getLoop())
  asyncCheck pub.runAsync()
  sub.connect("127.0.0.1", port)
  sub.subscribe("")
  await sleepAsync(500)
  # Pre-register waiters before the burst (rendezvous semantics, see above).
  var futs: seq[Future[SubMessage]]
  for _ in 0 ..< N:
    futs.add(sub.recvAsync(RecvTimeoutMs))
  let t0 = monoNs()
  for _ in 0 ..< N:
    doAssert pub.publish(payload)
  var recvTs: seq[int64]
  var ok = true
  try:
    for f in futs:
      discard await f
      recvTs.add(monoNs())
  except CatchableError as e:
    echo "async_pubsub_1sub: incomplete (", recvTs.len, "/", N, "): ", e.msg
    ok = false
  let elapsed = monoNs() - t0
  if ok:
    var deltas: seq[int64]
    for i in 1 ..< recvTs.len:
      deltas.add(recvTs[i] - recvTs[i-1])
    allRows.add BenchRow(label: "async_pubsub_1sub", n: N,
      size: PayloadLen, totalNs: elapsed, perMsgNs: deltas)
  pub.stop()
  await sleepAsync(30)
  sub.close()
  pub.close()

proc main() {.async.} =
  await benchPairLatencyAsync()
  await benchPairThroughputAsync()
  await benchPairThroughputBatchAsync()
  await benchReqrepAsync()
  await benchPushpullAsync()
  await benchPubsubAsync()
  echo renderTable()

waitFor main()
