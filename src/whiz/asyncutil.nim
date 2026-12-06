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
## `poll(0)` + `sleepAsync(1)` until the future settles.
## Sync callback behavior is unchanged; async waiters coexist with
## `onMessage` style handlers.

import std/asyncdispatch except Callback
import powpow/[loop, types]

export asyncdispatch, loop, types

type
  WhizTimeoutError* = object of CatchableError
  WhizClosedError* = object of CatchableError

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
  while not fut.finished:
    if lp.stopped():
      if not fut.finished:
        fut.fail(newException(WhizClosedError, "loop stopped while awaiting message"))
      break
    lp.poll(0)
    if not fut.finished:
      await sleepAsync(1)

proc ensurePump*[T](lp: Loop; fut: Future[T]) =
  if not lp.isRunning():
    discard pumpUntil[T](lp, fut)

proc runLoopAsync*(lp: Loop): Future[void] {.async.} =
  lp.beginRun()
  try:
    while not lp.stopped():
      lp.poll(0)
      if lp.stopped():
        break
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
