# Whiz Message Queue — A message queue library implementing ZMTP 3.0 in Nim.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/whiz

## Shared asyncdispatch helpers for whiz sockets.
##
## All async socket methods follow the powpow precedent
## (`proto/httpclient`, `proto/httpserver`, `net/dns`):
## futures complete on the loop thread, and an owned-loop pump drives
## `poll(0)` until the future settles. The pump spins without delay while
## tracked waiters are settling and backs off to `sleepAsync(1)` when
## quiet, so busy phases skip the 1ms cooperative quantization while an
## idle pump does not burn a core.
## Sync callback behavior is unchanged; async waiters coexist with
## `onMessage` style handlers.

import std/asyncdispatch except Callback
import std/locks
import powpow/[loop, types]

export asyncdispatch, loop, types

type
  WhizTimeoutError* = object of CatchableError
  WhizClosedError* = object of CatchableError

const SettleSlots = 64
var settleLock: Lock
initLock(settleLock)
var settleKeys: array[SettleSlots, pointer]
var settleVals: array[SettleSlots, int]

proc slotFor(key: pointer): int {.inline.} =
  (cast[int](key) shr 4) and (SettleSlots - 1)

proc settledCount(lp: Loop): int =
  ## Settles recorded for `lp` since process start (mod 2^63). Colliding
  ## loops share a slot, last writer wins; a collision only flips one
  ## sleep decision, so exactness is unnecessary.
  let key = cast[pointer](lp)
  let s = slotFor(key)
  withLock(settleLock):
    if settleKeys[s] == key:
      result = settleVals[s]
    else:
      result = 0

proc newTrackedFuture*[T](loop: Loop): Future[T] =
  ## Creates a recv-path Future that reports its settle to the pump.
  ## Use for every waiter that `runLoopAsync` should spin for; completions
  ## (or failures) flip the pump from `sleepAsync(1)` to `sleepAsync(0)`.
  ## The settle callback captures only the loop's address (a value) and
  ## touches only lock-guarded value arrays, satisfying asyncdispatch's
  ## `gcsafe` requirement.
  result = newFuture[T]()
  let fut = result
  let key = cast[pointer](loop)
  fut.addCallback(proc() {.closure, gcsafe.} =
    let s = slotFor(key)
    withLock(settleLock):
      settleKeys[s] = key
      settleVals[s] = settleVals[s] + 1)

proc copyBytesToString*(data: openArray[byte]): string =
  result = newString(data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc copyFramesToStrings*(frames: seq[seq[byte]]): seq[string] =
  result = newSeq[string](frames.len)
  for i, f in frames:
    result[i] = newString(f.len)
    if f.len > 0:
      copyMem(addr result[i][0], unsafeAddr f[0], f.len)

proc completeOldest[T](pending: var seq[Future[T]]; value: T) =
  while pending.len > 0:
    let fut = pending[0]
    pending.del(0)
    if fut != nil and not fut.finished:
      fut.complete(value)
      return

proc failAll[T](pending: var seq[Future[T]]; err: ref CatchableError) =
  while pending.len > 0:
    let fut = pending.pop()
    if fut != nil and not fut.finished:
      fut.fail(err)

proc failPendingWith*[T](pending: var seq[Future[T]]; msg: string) =
  failAll(pending, newException(WhizClosedError, msg))

proc completePendingWith*[T](pending: var seq[Future[T]]; value: T) =
  completeOldest(pending, value)

proc pumpUntil[T](lp: Loop; fut: Future[T]): Future[void] {.async.} =
  var lastSeen = settledCount(lp)
  while not fut.finished:
    if lp.stopped():
      if not fut.finished:
        fut.fail(newException(WhizClosedError, "loop stopped while awaiting message"))
      break
    lp.poll(0)
    if not fut.finished:
      # Spin without delay while waiters are settling; back off to 1ms
      # once quiet so an idle pump does not burn a core.
      let now = settledCount(lp)
      if now != lastSeen:
        lastSeen = now
        await sleepAsync(0)
      else:
        await sleepAsync(1)

proc ensurePump*[T](lp: Loop; fut: Future[T]) =
  if not lp.isRunning():
    discard pumpUntil[T](lp, fut)

proc runLoopAsync*(lp: Loop): Future[void] {.async.} =
  lp.beginRun()
  try:
    var lastSeen = settledCount(lp)
    while not lp.stopped():
      lp.poll(0)
      if lp.stopped():
        break
      let now = settledCount(lp)
      if now != lastSeen:
        lastSeen = now
        await sleepAsync(0)
      else:
        await sleepAsync(1)
  finally:
    lp.endRun()

proc armTimeoutFor*[T](lp: Loop; fut: Future[T]; timeoutMs: int): TimerId =
  if timeoutMs < 0:
    return TimerId(0)
  lp.addTimer(timeoutMs, proc(id: int) =
    if not fut.finished:
      fut.fail(newException(WhizTimeoutError, "async receive timed out")))

proc cancelTimeoutFor*[T](lp: Loop; id: TimerId; fut: Future[T]) =
  if id != TimerId(0):
    fut.addCallback(proc() {.closure.} =
      lp.cancelTimer(id))
