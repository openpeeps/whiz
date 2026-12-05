# Whiz Message Queue — A message queue library implementing ZMTP 3.0 in Nim.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/whiz

## RADIO/DISH — Datagram socket pattern over UDP.
##
## RADIO broadcasts each message with a group; DISH sockets receive the
## messages for the groups they joined. There is no connection, no
## greeting, and no handshake: every datagram is self-contained.
##
## Wire format (one UDP datagram, ZMTP 3.0 frame encoding, no greeting):
##   [MORE frame: group][final frame: payload]
## Short (2-byte header) and long (10-byte header) forms both apply.
## A datagram is exactly two frames: anything else (a lone frame, a third
## frame, a COMMAND frame) is dropped. Groups match exactly; a dish that
## joined "" receives every group, mirroring SUBSCRIBE("").
##
## Practical ceiling: datagrams larger than the receive buffer are
## truncated by the OS before whiz ever sees them, so `send` refuses
## payloads whose encoded size exceeds `DefaultBufSize` (4096 bytes
## unless raised with `-d:powpowReadBufSize=N` on both sides).
## POSIX and Windows; no TLS (use CURVE over TCP when you need secrecy).

import std/[sequtils]
import powpow/[loop, types, net/udp]
import powpow/net/common
import ./zmtp

export loop, types, udp, common, zmtp

type
  RadioSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sock: UdpSocket
    peers: seq[Sockaddr_storage]
    onClose*: proc() {.closure.}

  DishSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sock: UdpSocket
    groups: seq[string]
    onMessage*: proc(group: openArray[byte]; data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}

# ── RadioSocket ─────────────────────────────────────────────────────────────

proc newRadioSocket*(loop: Loop): RadioSocket =
  RadioSocket(loop: loop, peers: @[], ownsLoop: false)

proc newRadioSocket*(): RadioSocket =
  ## Creates a RADIO socket with its own event loop. Call connect (possibly
  ## several times, once per dish) before send; close() frees the owned loop.
  RadioSocket(loop: newLoop(), peers: @[], ownsLoop: true)

proc getLoop*(s: RadioSocket): Loop {.inline.} = s.loop
proc run*(s: RadioSocket) {.inline.} = s.loop.run()
proc runOnce*(s: RadioSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: RadioSocket) {.inline.} = s.loop.stop()
proc stopped*(s: RadioSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: RadioSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: RadioSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: RadioSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: RadioSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: RadioSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: RadioSocket; cb: Callback) {.inline.} =
  s.loop.deferCall(cb)

proc connect*(s: RadioSocket; address: string; port: int) =
  ## Adds a dish to the broadcast list. May be called several times.
  if s.sock == nil:
    s.sock = bindUdp(s.loop, "0.0.0.0", 0,
      proc(sender: Sockaddr_storage; data: openArray[byte]) {.closure.} =
        discard) # send-only; stray inbound datagrams are ignored
  s.peers.add(resolveAddr(address, port, SOCK_DGRAM))

proc send*(s: RadioSocket; group, data: openArray[byte]): bool {.discardable.} =
  ## Broadcasts one datagram (group + payload) to every connected dish.
  ## Returns false when nothing was delivered (no peers, an oversized
  ## datagram, or a transport error on every peer).
  if s.sock == nil or s.peers.len == 0: return false
  var dgram = encodeFrame(ZmtpMore, group)
  let tail = encodeFrame(0, data)
  if dgram.len + tail.len > DefaultBufSize: return false
  dgram.add(tail.toOpenArray(0, tail.high))
  result = false
  for peer in s.peers:
    if s.sock.sendTo(dgram.toOpenArray(0, dgram.high), peer) == dgram.len:
      result = true

proc send*(s: RadioSocket; group, data: string): bool {.discardable.} =
  ## String overload of send.
  s.send(group.toOpenArrayByte(0, group.high),
         data.toOpenArrayByte(0, data.high))

proc close*(s: RadioSocket) =
  if s.sock != nil:
    s.sock.close()
    s.sock = nil
  s.peers.setLen(0)
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

# ── DishSocket ──────────────────────────────────────────────────────────────

proc newDishSocket*(loop: Loop): DishSocket =
  DishSocket(loop: loop, groups: @[], ownsLoop: false)

proc newDishSocket*(): DishSocket =
  ## Creates a DISH socket with its own event loop. Call bind, then join.
  DishSocket(loop: newLoop(), groups: @[], ownsLoop: true)

proc getLoop*(s: DishSocket): Loop {.inline.} = s.loop
proc run*(s: DishSocket) {.inline.} = s.loop.run()
proc runOnce*(s: DishSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: DishSocket) {.inline.} = s.loop.stop()
proc stopped*(s: DishSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: DishSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: DishSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: DishSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: DishSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: DishSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: DishSocket; cb: Callback) {.inline.} =
  s.loop.deferCall(cb)

proc dishMatches(groups: seq[string]; body: ptr byte; bodyLen: int): bool =
  for g in groups:
    if g.len == 0: return true
    if g.len == bodyLen and bodyLen > 0 and
        equalMem(addr g[0], body, bodyLen):
      return true
  false

proc feedDish(s: DishSocket; data: openArray[byte]) =
  if data.len == 0: return
  let base = cast[ptr byte](unsafeAddr data[0])
  let (ok1, f1, gb, glen, c1) = readFrame(base, data.len)
  if not ok1: return
  if (f1 and ZmtpMore) == 0: return
  if (f1 and ZmtpCommand) != 0: return
  if c1 >= data.len: return
  let second = cast[ptr byte](cast[int](base) + c1)
  let (ok2, f2, pb, plen, c2) = readFrame(second, data.len - c1)
  if not ok2: return
  if (f2 and ZmtpMore) != 0: return
  if (f2 and ZmtpCommand) != 0: return
  if c1 + c2 != data.len: return # exactly two frames per datagram
  if not dishMatches(s.groups, gb, glen): return
  if s.onMessage == nil: return
  let gv = cast[ptr UncheckedArray[byte]](gb)
  let pv = cast[ptr UncheckedArray[byte]](pb)
  s.onMessage(gv.toOpenArray(0, glen - 1), pv.toOpenArray(0, plen - 1))

proc `bind`*(s: DishSocket; address: string; port: int) =
  if s.sock != nil:
    s.sock.close()
    s.sock = nil
  let self = s
  s.sock = bindUdp(s.loop, address, port,
    proc(sender: Sockaddr_storage; data: openArray[byte]) {.closure.} =
      self.feedDish(data))

proc join*(s: DishSocket; group: string) =
  ## Joins a group. Joining "" receives every group.
  if group notin s.groups:
    s.groups.add(group)

proc leave*(s: DishSocket; group: string) =
  s.groups.keepItIf(it != group)

proc close*(s: DishSocket) =
  if s.sock != nil:
    s.sock.close()
    s.sock = nil
  s.groups.setLen(0)
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()
