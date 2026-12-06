# Whiz Message Queue — A message queue library implementing ZMTP 3.0 in Nim.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/whiz

## Publish-Subscribe messaging built on ZMTP 3.0 and powpow TCP.

import std/[tables, sequtils, strutils]
import powpow/[loop, types, net/tcp]
import ./zmtp
import ./asyncutil
import ./auth
import ./curve
import ./tls

export loop, types, tcp, zmtp, auth, curve, tls, asyncutil

type
  SubMessage* = tuple[topic: string, data: string]

# ── TopicHub (in-process pub/sub) ──────────────────────────────────────────

type
  TopicHandler* = proc(topic: openArray[byte]; data: openArray[byte]) {.closure.}

  TopicHub* = ref object
    loop: Loop
    ownsLoop: bool
    subs: Table[string, seq[TopicHandler]]

proc newTopicHub*(loop: Loop): TopicHub =
  TopicHub(loop: loop, subs: initTable[string, seq[TopicHandler]](), ownsLoop: false)

proc newTopicHub*(): TopicHub =
  ## Creates a hub with its own event loop.
  TopicHub(loop: newLoop(), subs: initTable[string, seq[TopicHandler]](), ownsLoop: true)

proc getLoop*(h: TopicHub): Loop {.inline.} = h.loop
proc run*(h: TopicHub) {.inline.} = h.loop.run()
proc runOnce*(h: TopicHub) {.inline.} = h.loop.runOnce()
proc stop*(h: TopicHub) {.inline.} = h.loop.stop()
proc stopped*(h: TopicHub): bool {.inline.} = h.loop.stopped()
proc addTimer*(h: TopicHub; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  h.loop.addTimer(delayMs, cb)
proc addInterval*(h: TopicHub; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  h.loop.addInterval(intervalMs, cb)
proc cancelTimer*(h: TopicHub; id: TimerId) {.inline.} =
  h.loop.cancelTimer(id)
proc pauseTimer*(h: TopicHub; id: TimerId) {.inline.} =
  h.loop.pauseTimer(id)
proc resumeTimer*(h: TopicHub; id: TimerId) {.inline.} =
  h.loop.resumeTimer(id)
proc deferCall*(h: TopicHub; cb: types.Callback) {.inline.} =
  h.loop.deferCall(cb)

proc close*(h: TopicHub) =
  h.subs.clear()
  if h.ownsLoop and h.loop != nil:
    h.loop.close()

proc subscribe*(hub: TopicHub; topic: string; handler: TopicHandler) =
  if hub.subs.hasKey(topic):
    hub.subs[topic].add(handler)
  else:
    hub.subs[topic] = @[handler]

proc unsubscribe*(hub: TopicHub; topic: string; handler: TopicHandler) =
  if hub.subs.hasKey(topic):
    hub.subs[topic].keepItIf(it != handler)

proc publish*(hub: TopicHub; topic: string; data: string) =
  for t, handlers in hub.subs:
    if topic.startsWith(t):
      let t2 = topic
      let d2 = data
      for i in 0 ..< handlers.len:
        let h = handlers[i]
        hub.loop.deferCall(proc() =
          h(t2.toOpenArrayByte(0, t2.high), d2.toOpenArrayByte(0, d2.high)))

# ── Subscriber (per-connection state for PUB socket) ─────────────────────────

type
  Subscriber* = ref object
    zc: ZmtpConnection
    topics: seq[string]

  PubSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    server: TcpServer
    subs: seq[Subscriber]
    authMech: string
    authPubKey, authSecKey, authSrvKey: array[32, uint8]
    tls: TlsConfig
    authVouchPub: array[32, uint8]
    authVouchSec: array[64, uint8]
    hasVouch: bool
    expectedVouchPub: array[32, uint8]
    requireVouch: bool

  SubSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    pubConns: seq[ZmtpConnection]
    subscriptions: seq[string]
    onMessage*: proc(topic: openArray[byte]; data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRecv: seq[Future[SubMessage]]
    authMech: string
    authPubKey, authSecKey, authSrvKey: array[32, uint8]
    tls: TlsConfig
    authVouchPub: array[32, uint8]
    authVouchSec: array[64, uint8]
    hasVouch: bool
    expectedVouchPub: array[32, uint8]
    requireVouch: bool

proc setCurveKeypair*(pub: PubSocket; publicKey, secretKey: array[32, uint8]) =
  pub.authMech = "CURVE"
  pub.authPubKey = publicKey
  pub.authSecKey = secretKey

proc setCurveClient*(sub: SubSocket; publicKey, secretKey, serverKey: array[32, uint8]) =
  sub.authMech = "CURVE"
  sub.authPubKey = publicKey
  sub.authSecKey = secretKey
  sub.authSrvKey = serverKey

proc setTlsServer*(s: PubSocket | SubSocket; certFile, keyFile: string) =
  ## Enables TLS for accepted connections (TCP only, POSIX only). Call
  ## before bind. Raises SslError when the cert and key do not match.
  enableTlsServer(s.tls, certFile, keyFile)

proc setTlsClient*(s: PubSocket | SubSocket; verifyPeer = true; serverName = "") =
  ## Enables TLS for outbound connections (TCP only, POSIX only). Call
  ## before connect. Pass verifyPeer=false for self-signed test certs.
  enableTlsClient(s.tls, verifyPeer, serverName)

proc setTlsAlpn*(s: PubSocket | SubSocket; protos: openArray[string]) =
  if s.tls != nil:
    s.tls.setTlsAlpn(protos)

proc setTlsKtlsAuto*(s: PubSocket | SubSocket; zerocopySendfile = false) =
  if s.tls == nil: s.tls = TlsConfig()
  s.tls.enableTlsKtls(zerocopySendfile)

proc setTlsKtlsRequired*(s: PubSocket | SubSocket; zerocopySendfile = false) =
  if s.tls == nil: s.tls = TlsConfig()
  s.tls.configureTlsKtls(KtlsRequired, zerocopySendfile)

proc setCurveVouch*(s: PubSocket | SubSocket; vouchPub: array[32, uint8];
                     vouchSec: array[64, uint8]) =
  s.authVouchPub = vouchPub
  s.authVouchSec = vouchSec
  s.hasVouch = true
  if s.authMech == "": s.authMech = "CURVE"

proc setCurveExpectedVouch*(s: PubSocket | SubSocket; vouchPub: array[32, uint8]) =
  s.expectedVouchPub = vouchPub
  s.requireVouch = true
  if s.authMech == "": s.authMech = "CURVE"

proc setBatching*(pub: PubSocket; on: bool = true) =
  ## Coalesces sends into bulk writes. Enable for floods.
  pub.batchWrites = on
  for sub in pub.subs:
    if sub.zc != nil: sub.zc.conn.setBatching(on)

proc setBatching*(sub: SubSocket; on: bool = true) =
  sub.batchWrites = on
  for zc in sub.pubConns:
    zc.conn.setBatching(on)

proc setSendBufferSize*(pub: PubSocket; bytes: int) =
  ## Hints the kernel send-buffer size for current and future connections.
  pub.sndBufSize = bytes
  for sub in pub.subs:
    if sub.zc != nil: sub.zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(pub: PubSocket; bytes: int) =
  pub.rcvBufSize = bytes
  for sub in pub.subs:
    if sub.zc != nil: sub.zc.conn.setRecvBufferSize(bytes)

proc setSendBufferSize*(sub: SubSocket; bytes: int) =
  sub.sndBufSize = bytes
  for zc in sub.pubConns:
    zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(sub: SubSocket; bytes: int) =
  sub.rcvBufSize = bytes
  for zc in sub.pubConns:
    zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(pub: PubSocket): int =
  var total = 0
  for sub in pub.subs:
    if sub.zc != nil: total += sub.zc.pendingBytes()
  total

proc pendingBytes*(sub: SubSocket): int =
  var total = 0
  for zc in sub.pubConns:
    total += zc.pendingBytes()
  total


# ── PubSocket ────────────────────────────────────────────────────────────────

proc newPubSocket*(loop: Loop): PubSocket =
  ## Creates a PUB socket on `loop`. Call `bind` to listen.
  PubSocket(loop: loop, subs: @[], ownsLoop: false)

proc newPubSocket*(): PubSocket =
  ## Creates a PUB socket with its own event loop. Call `bind` to listen;
  ## `close` frees the owned loop.
  PubSocket(loop: newLoop(), subs: @[], ownsLoop: true)

proc `bind`*(pub: PubSocket; address: string; port: int = 0;
             transport: Transport = TransportTcp) =
  let ps = pub
  if ps.server != nil:
    ps.server.close()
    ps.server = nil

  proc feedData(conn: Connection; data: openArray[byte]) =
    let zc = cast[ZmtpConnection](conn.data)
    if zc != nil: zc.feed(data)

  proc onAccept(conn: Connection) =
    if transport == TransportTcp and not wrapServerConn(conn, ps.tls): return
    let mech = if ps.authMech.len > 0: ps.authMech else: "NULL"
    let zc = initZmtpConnection(conn, asServer = true, mech)
    zc.socketType = "PUB"
    conn.data = cast[pointer](zc)
    applyConnOpts(ps, zc)
    if ps.authMech == "CURVE":
      curve.setCurveKeypair(zc, ps.authPubKey, ps.authSecKey)
      if ps.hasVouch:
        curve.setCurveVouch(zc, ps.authVouchPub, ps.authVouchSec)
      if ps.requireVouch:
        curve.setCurveExpectedVouch(zc, ps.expectedVouchPub)
    var sub = Subscriber(zc: zc, topics: @[])

    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "SUB":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        ps.subs.keepItIf(it != sub)

    zc.onSubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
      let s = newString(topic.len)
      if topic.len > 0:
        copyMem(addr s[0], addr topic[0], topic.len)
      if s notin sub.topics:
        sub.topics.add(s)
    zc.onUnsubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
      let s = newString(topic.len)
      if topic.len > 0:
        copyMem(addr s[0], addr topic[0], topic.len)
      sub.topics.keepItIf(it != s)
    zc.onClose = proc(zc: ZmtpConnection) =
      ps.subs.keepItIf(it != sub)

    ps.subs.add(sub)

  proc onConnClosed(conn: Connection) =
    let zc = cast[ZmtpConnection](conn.data)
    if zc != nil and zc.state != ZmtpClosed:
      zc.state = ZmtpClosed
      if zc.onClose != nil: zc.onClose(zc)

  ps.server = newTcpServer(ps.loop, onAccept = onAccept, onData = feedData,
                           onClose = onConnClosed)
  case transport
  of TransportTcp:
    ps.server.listen(address, port)
  of TransportUnix:
    when not defined(windows):
      ps.server.listenUnix(address)
    else:
      raise newException(NetError, "Unix sockets not supported on Windows")

proc newPubSocket*(loop: Loop; address: string; port: int = 0;
                   transport: Transport = TransportTcp): PubSocket =
  ## Binds immediately (legacy convenience).
  ## Prefer `newPubSocket(loop)` + `bind` to match the other sockets.
  result = newPubSocket(loop)
  result.bind(address, port, transport)

proc newPubSocket*(address: string; port: int = 0;
                   transport: Transport = TransportTcp): PubSocket =
  ## Creates a PUB socket with its own event loop and binds immediately.
  result = newPubSocket()
  result.bind(address, port, transport)

proc getLoop*(s: PubSocket): Loop {.inline.} = s.loop
proc getLoop*(s: SubSocket): Loop {.inline.} = s.loop
proc run*(s: PubSocket) {.inline.} = s.loop.run()
proc run*(s: SubSocket) {.inline.} = s.loop.run()
proc runOnce*(s: PubSocket) {.inline.} = s.loop.runOnce()
proc runOnce*(s: SubSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: PubSocket) {.inline.} = s.loop.stop()
proc stop*(s: SubSocket) {.inline.} = s.loop.stop()
proc stopped*(s: PubSocket): bool {.inline.} = s.loop.stopped()
proc stopped*(s: SubSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: PubSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addTimer*(s: SubSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: PubSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc addInterval*(s: SubSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: PubSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc cancelTimer*(s: SubSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: PubSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc pauseTimer*(s: SubSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: PubSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc resumeTimer*(s: SubSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: PubSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)
proc deferCall*(s: SubSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc close*(pub: PubSocket) =
  for sub in pub.subs:
    sub.zc.close()
  pub.subs.setLen(0)
  if pub.server != nil:
    pub.server.close()
  if pub.ownsLoop and pub.loop != nil:
    pub.loop.close()

proc publish*(pub: PubSocket; data: string): bool {.discardable.} =
  ## Sends to every subscriber with a matching topic. Returns true when no
  ## matching send failed (vacuously true when nothing matched); false means
  ## at least one matched subscriber's transport is dead and that copy was
  ## not delivered.
  result = true
  for sub in pub.subs:
    if sub.topics.len > 0:
      for t in sub.topics:
        if t.len == 0 or data.startsWith(t):
          if not sub.zc.sendMessage(data.toOpenArrayByte(0, data.high)):
            result = false
          break

# ── SubSocket ────────────────────────────────────────────────────────────────

proc newSubSocket*(loop: Loop): SubSocket =
  SubSocket(loop: loop, pubConns: @[], subscriptions: @[], ownsLoop: false)

proc newSubSocket*(): SubSocket =
  ## Creates a SUB socket with its own event loop.
  SubSocket(loop: newLoop(), pubConns: @[], subscriptions: @[], ownsLoop: true)


proc connect*(sub: SubSocket; address: string; port: int = 0;
              transport: Transport = TransportTcp) =
  proc onConnect(conn: Connection) =
    if transport == TransportTcp and not wrapClientConn(conn, sub.tls): return
    let mech = if sub.authMech.len > 0: sub.authMech else: "NULL"
    let zc = initZmtpConnection(conn, asServer = false, mech)
    zc.socketType = "SUB"
    conn.data = cast[pointer](zc)
    applyConnOpts(sub, zc)
    if sub.authMech == "CURVE":
      curve.setCurveKeypair(zc, sub.authPubKey, sub.authSecKey)
      if sub.authSrvKey != default(array[32, uint8]):
        curve.setCurveServerKey(zc, sub.authSrvKey)
      if sub.hasVouch:
        curve.setCurveVouch(zc, sub.authVouchPub, sub.authVouchSec)
      if sub.requireVouch:
        curve.setCurveExpectedVouch(zc, sub.expectedVouchPub)

    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "PUB":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        sub.pubConns.keepItIf(it != zc)
        return
      for s in sub.subscriptions:
        var frame = newSeq[byte](1 + s.len)
        frame[0] = 1
        if s.len > 0:
          copyMem(addr frame[1], addr s[0], s.len)
        discard zc.sendCommand("SUBSCRIBE", frame)

    zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      if sub.pendingRecv.len > 0:
        let s = copyBytesToString(data)
        completePendingWith[SubMessage](sub.pendingRecv, (topic: s, data: s))
      if sub.onMessage != nil:
        sub.onMessage(data, data)

    zc.onClose = proc(zc: ZmtpConnection) =
      sub.pubConns.keepItIf(it != zc)
      if sub.onClose != nil: sub.onClose()

    sub.pubConns.add(zc)

  proc feedData(conn: Connection; data: openArray[byte]) =
    let zc = cast[ZmtpConnection](conn.data)
    if zc != nil: zc.feed(data)

  proc onClose(conn: Connection) =
    let zc = cast[ZmtpConnection](conn.data)
    if zc != nil and zc.onClose != nil:
      zc.state = ZmtpClosed
      zc.onClose(zc)

  case transport
  of TransportTcp:
    sub.loop.connect(address, port, onConnect, feedData, onClose)
  of TransportUnix:
    when not defined(windows):
      sub.loop.connectUnix(address, onConnect, feedData, onClose)
    else:
      raise newException(NetError, "Unix sockets not supported on Windows")

proc close*(sub: SubSocket) =
  failPendingWith[SubMessage](sub.pendingRecv, "socket closed while awaiting message")
  for zc in sub.pubConns:
    zc.close()
  sub.pubConns.setLen(0)
  if sub.ownsLoop and sub.loop != nil:
    sub.loop.close()

proc subscribe*(sub: SubSocket; topic: string) =
  if topic notin sub.subscriptions:
    sub.subscriptions.add(topic)
  for zc in sub.pubConns:
    if zc.state == ZmtpEstablished:
      var frame = newSeq[byte](1 + topic.len)
      frame[0] = 1
      if topic.len > 0:
        copyMem(addr frame[1], addr topic[0], topic.len)
      discard zc.sendCommand("SUBSCRIBE", frame)

proc unsubscribe*(sub: SubSocket; topic: string) =
  sub.subscriptions.keepItIf(it != topic)
  for zc in sub.pubConns:
    if zc.state == ZmtpEstablished:
      var frame = newSeq[byte](1 + topic.len)
      frame[0] = 0
      if topic.len > 0:
        copyMem(addr frame[1], addr topic[0], topic.len)
      discard zc.sendCommand("UNSUBSCRIBE", frame)

# ── Async API ─────────────────────────────────────────────────────────────────

proc recvAsync*(sub: SubSocket; timeoutMs: int = -1): Future[SubMessage] =
  ## Awaitable receive of the next SUB message. Coexists with `onMessage`;
  ## the payload is copied to an owned string before the future completes.
  ## Topic equals data (pub/sub carries a single frame); use prefix matching
  ## on `topic`/`data` for filtering.
  let fut = newTrackedFuture[SubMessage](sub.loop)
  sub.pendingRecv.add(fut)
  let tid = armTimeoutFor[SubMessage](sub.loop, fut, timeoutMs)
  cancelTimeoutFor[SubMessage](sub.loop, tid, fut)
  ensurePump[SubMessage](sub.loop, fut)
  fut

proc sendAsync*(pub: PubSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `publish` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(pub.publish(data))
  fut

proc publishAsync*(pub: PubSocket; data: string): Future[bool] =
  ## Naming-symmetry alias for `sendAsync`; publishes `data` to subscribers.
  let fut = newFuture[bool]()
  fut.complete(pub.publish(data))
  fut

proc runAsync*(s: PubSocket | SubSocket | TopicHub): Future[void] {.async.} =
  ## Drives the socket/hub loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)
