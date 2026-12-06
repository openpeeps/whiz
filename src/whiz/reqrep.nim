# Whiz Message Queue — A message queue library implementing ZMTP 3.0 in Nim.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/whiz

## REQ/REP — Request-Reply socket pattern.

import powpow/[loop, types, net/tcp]
import ./zmtp
import ./asyncutil
import ./auth
import ./curve
import ./tls

export loop, types, tcp, zmtp, auth, curve, tls, asyncutil

type
  ReqSocket* = ref object
    loop:       Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    conn:       ZmtpConnection
    waiting:    bool
    onReply*:   proc(data: openArray[byte]) {.closure.}
    onClose*:   proc() {.closure.}
    pendingReply: Future[string]
    authMech:   string
    authPubKey, authSecKey, authSrvKey: array[32, uint8]
    tls: TlsConfig
    authVouchPub: array[32, uint8]
    authVouchSec: array[64, uint8]
    hasVouch: bool
    expectedVouchPub: array[32, uint8]
    requireVouch: bool

  RepSocket* = ref object
    loop:       Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    conn:       ZmtpConnection
    server:     TcpServer
    hasRequest: bool
    onRequest*: proc(data: openArray[byte]) {.closure.}
    onClose*:   proc() {.closure.}
    pendingRequest: seq[Future[string]]
    authMech:   string
    authPubKey, authSecKey, authSrvKey: array[32, uint8]
    tls: TlsConfig
    authVouchPub: array[32, uint8]
    authVouchSec: array[64, uint8]
    hasVouch: bool
    expectedVouchPub: array[32, uint8]
    requireVouch: bool

proc setCurveKeypair*(rep: RepSocket; publicKey, secretKey: array[32, uint8]) =
  rep.authMech = "CURVE"
  rep.authPubKey = publicKey
  rep.authSecKey = secretKey

proc setCurveClient*(req: ReqSocket; publicKey, secretKey, serverKey: array[32, uint8]) =
  req.authMech = "CURVE"
  req.authPubKey = publicKey
  req.authSecKey = secretKey
  req.authSrvKey = serverKey

proc setTlsServer*(s: ReqSocket | RepSocket; certFile, keyFile: string) =
  ## Enables TLS for accepted connections (TCP only, POSIX only). Call
  ## before bind. Raises SslError when the cert and key do not match.
  enableTlsServer(s.tls, certFile, keyFile)

proc setTlsClient*(s: ReqSocket | RepSocket; verifyPeer = true; serverName = "") =
  ## Enables TLS for outbound connections (TCP only, POSIX only). Call
  ## before connect. Pass verifyPeer=false for self-signed test certs.
  enableTlsClient(s.tls, verifyPeer, serverName)

proc setTlsAlpn*(s: ReqSocket | RepSocket; protos: openArray[string]) =
  if s.tls != nil:
    s.tls.setTlsAlpn(protos)

proc setTlsKtlsAuto*(s: ReqSocket | RepSocket; zerocopySendfile = false) =
  if s.tls == nil: s.tls = TlsConfig()
  s.tls.enableTlsKtls(zerocopySendfile)

proc setTlsKtlsRequired*(s: ReqSocket | RepSocket; zerocopySendfile = false) =
  if s.tls == nil: s.tls = TlsConfig()
  s.tls.configureTlsKtls(KtlsRequired, zerocopySendfile)

proc setCurveVouch*(s: ReqSocket | RepSocket; vouchPub: array[32, uint8];
                     vouchSec: array[64, uint8]) =
  s.authVouchPub = vouchPub
  s.authVouchSec = vouchSec
  s.hasVouch = true
  if s.authMech == "": s.authMech = "CURVE"

proc setCurveExpectedVouch*(s: ReqSocket | RepSocket; vouchPub: array[32, uint8]) =
  s.expectedVouchPub = vouchPub
  s.requireVouch = true
  if s.authMech == "": s.authMech = "CURVE"

proc setBatching*(s: ReqSocket | RepSocket; on: bool = true) =
  ## Coalesces sends into bulk writes. Enable for floods.
  s.batchWrites = on
  if s.conn != nil:
    s.conn.conn.setBatching(on)

proc setSendBufferSize*(s: ReqSocket | RepSocket; bytes: int) =
  ## Hints the kernel send-buffer size for current and future connections.
  s.sndBufSize = bytes
  if s.conn != nil:
    s.conn.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: ReqSocket | RepSocket; bytes: int) =
  s.rcvBufSize = bytes
  if s.conn != nil:
    s.conn.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: ReqSocket | RepSocket): int =
  if s.conn != nil: s.conn.pendingBytes()
  else: 0


# ── REQ ─────────────────────────────────────────────────────────────────────

proc newReqSocket*(loop: Loop): ReqSocket =
  ReqSocket(loop: loop, ownsLoop: false)

proc newReqSocket*(): ReqSocket =
  ## Creates a REQ socket with its own event loop.
  ReqSocket(loop: newLoop(), ownsLoop: true)

proc getLoop*(s: ReqSocket): Loop {.inline.} = s.loop
proc run*(s: ReqSocket) {.inline.} = s.loop.run()
proc runOnce*(s: ReqSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: ReqSocket) {.inline.} = s.loop.stop()
proc stopped*(s: ReqSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: ReqSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: ReqSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: ReqSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: ReqSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: ReqSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: ReqSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc send*(req: ReqSocket; data: string): bool {.discardable.} =
  ## Returns false when no request was sent (no connection, not established,
  ## a reply is still pending, or the transport is dead).
  if req.conn != nil and req.conn.state == ZmtpEstablished and not req.waiting:
    req.waiting = true
    if req.conn.sendMessage(data.toOpenArrayByte(0, data.high)):
      return true
    # Transport died mid-send; release the alternation lock so the socket
    # does not wedge in `waiting` forever.
    req.waiting = false
  false

proc close*(req: ReqSocket) =
  if req.pendingReply != nil and not req.pendingReply.finished:
    req.pendingReply.fail(newException(WhizClosedError, "socket closed while awaiting reply"))
  req.pendingReply = nil
  if req.conn != nil:
    req.conn.close()
    req.conn = nil
  if req.onClose != nil: req.onClose()
  if req.ownsLoop and req.loop != nil:
    req.loop.close()

proc connect*(req: ReqSocket; address: string; port: int = 0;
              transport: Transport = TransportTcp) =
  let ps = req

  proc onConnect(conn: Connection) =
    if transport == TransportTcp and not wrapClientConn(conn, ps.tls): return
    let mech = if ps.authMech.len > 0: ps.authMech else: "NULL"
    let zc = initZmtpConnection(conn, asServer = false, mech)
    zc.socketType = "REQ"
    conn.data = cast[pointer](zc)
    applyConnOpts(ps, zc)
    ps.conn = zc
    if ps.authMech == "CURVE":
      curve.setCurveKeypair(zc, ps.authPubKey, ps.authSecKey)
      if ps.hasVouch:
        curve.setCurveVouch(zc, ps.authVouchPub, ps.authVouchSec)
      if ps.requireVouch:
        curve.setCurveExpectedVouch(zc, ps.expectedVouchPub)
      if ps.authSrvKey != default(array[32, uint8]):
        curve.setCurveServerKey(zc, ps.authSrvKey)
      if ps.hasVouch:
        curve.setCurveVouch(zc, ps.authVouchPub, ps.authVouchSec)
      if ps.requireVouch:
        curve.setCurveExpectedVouch(zc, ps.expectedVouchPub)

    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "REP":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        ps.conn = nil
        return

    zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      ps.waiting = false
      if ps.pendingReply != nil and not ps.pendingReply.finished:
        ps.pendingReply.complete(copyBytesToString(data))
        ps.pendingReply = nil
      if ps.onReply != nil:
        ps.onReply(data)

    zc.onClose = proc(zc: ZmtpConnection) =
      ps.conn = nil
      if ps.pendingReply != nil and not ps.pendingReply.finished:
        ps.pendingReply.fail(newException(WhizClosedError, "connection closed while awaiting reply"))
        ps.pendingReply = nil
      if ps.onClose != nil: ps.onClose()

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
    req.loop.connect(address, port, onConnect, feedData, onClose)
  of TransportUnix:
    when not defined(windows):
      req.loop.connectUnix(address, onConnect, feedData, onClose)
    else:
      raise newException(NetError, "Unix sockets not supported on Windows")

# ── REP ─────────────────────────────────────────────────────────────────────

proc newRepSocket*(loop: Loop): RepSocket =
  RepSocket(loop: loop, ownsLoop: false)

proc newRepSocket*(): RepSocket =
  ## Creates a REP socket with its own event loop.
  RepSocket(loop: newLoop(), ownsLoop: true)

proc getLoop*(s: RepSocket): Loop {.inline.} = s.loop
proc run*(s: RepSocket) {.inline.} = s.loop.run()
proc runOnce*(s: RepSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: RepSocket) {.inline.} = s.loop.stop()
proc stopped*(s: RepSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: RepSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: RepSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: RepSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: RepSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: RepSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: RepSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc send*(rep: RepSocket; data: string): bool {.discardable.} =
  ## Returns false when no reply was sent (no connection, not established,
  ## no pending request, or the transport is dead).
  if rep.conn != nil and rep.conn.state == ZmtpEstablished and rep.hasRequest:
    rep.hasRequest = false
    if rep.conn.sendMessage(data.toOpenArrayByte(0, data.high)):
      return true
    # Transport died mid-send; allow a fresh request to be accepted.
    rep.hasRequest = true
  false

proc close*(rep: RepSocket) =
  failPendingWith[string](rep.pendingRequest, "socket closed while awaiting request")
  if rep.conn != nil:
    rep.conn.close()
    if rep.onClose != nil: rep.onClose()
    rep.conn = nil
  if rep.server != nil:
    rep.server.close()
    rep.server = nil
  if rep.ownsLoop and rep.loop != nil:
    rep.loop.close()

proc `bind`*(rep: RepSocket; address: string; port: int = 0;
             transport: Transport = TransportTcp) =
  let ps = rep

  proc feedData(conn: Connection; data: openArray[byte]) =
    let zc = cast[ZmtpConnection](conn.data)
    if zc != nil: zc.feed(data)

  proc onAccept(conn: Connection) =
    if transport == TransportTcp and not wrapServerConn(conn, ps.tls): return
    let mech = if ps.authMech.len > 0: ps.authMech else: "NULL"
    let zc = initZmtpConnection(conn, asServer = true, mech)
    zc.socketType = "REP"
    conn.data = cast[pointer](zc)
    applyConnOpts(ps, zc)
    ps.conn = zc
    if ps.authMech == "CURVE":
      curve.setCurveKeypair(zc, ps.authPubKey, ps.authSecKey)
      if ps.hasVouch:
        curve.setCurveVouch(zc, ps.authVouchPub, ps.authVouchSec)
      if ps.requireVouch:
        curve.setCurveExpectedVouch(zc, ps.expectedVouchPub)

    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "REQ":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        ps.conn = nil
        return
      if ps.server != nil:
        ps.server.close()
        ps.server = nil

    zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      if not ps.hasRequest:
        ps.hasRequest = true
        if ps.pendingRequest.len > 0:
          completePendingWith[string](ps.pendingRequest, copyBytesToString(data))
        if ps.onRequest != nil:
          ps.onRequest(data)

    zc.onClose = proc(zc: ZmtpConnection) =
      ps.conn = nil
      if ps.onClose != nil: ps.onClose()

  proc onConnClosed(conn: Connection) =
    let zc = cast[ZmtpConnection](conn.data)
    if zc != nil and zc.state != ZmtpClosed:
      zc.state = ZmtpClosed
      ps.hasRequest = false
      if zc.onClose != nil: zc.onClose(zc)

  ps.server = newTcpServer(rep.loop, onAccept = onAccept, onData = feedData,
                           onClose = onConnClosed)
  case transport
  of TransportTcp:
    ps.server.listen(address, port)
  of TransportUnix:
    when not defined(windows):
      ps.server.listenUnix(address)
    else:
      raise newException(NetError, "Unix sockets not supported on Windows")

# ── Async API ─────────────────────────────────────────────────────────────────

proc recvRequestAsync*(rep: RepSocket; timeoutMs: int = -1): Future[string] =
  let fut = newTrackedFuture[string](rep.loop)
  rep.pendingRequest.add(fut)
  let tid = armTimeoutFor[string](rep.loop, fut, timeoutMs)
  cancelTimeoutFor[string](rep.loop, tid, fut)
  ensurePump[string](rep.loop, fut)
  fut

proc replyAsync*(rep: RepSocket; data: string): Future[bool] =
  let fut = newFuture[bool]()
  fut.complete(rep.send(data))
  fut

proc recvReplyAsync*(req: ReqSocket; timeoutMs: int = -1): Future[string] =
  if req.pendingReply != nil and not req.pendingReply.finished:
    let f = newFuture[string]()
    f.fail(newException(ValueError, "concurrent recvReplyAsync not supported"))
    return f
  let fut = newTrackedFuture[string](req.loop)
  req.pendingReply = fut
  let tid = armTimeoutFor[string](req.loop, fut, timeoutMs)
  cancelTimeoutFor[string](req.loop, tid, fut)
  ensurePump[string](req.loop, fut)
  fut

proc requestAsync*(req: ReqSocket; data: string;
    timeoutMs: int = -1): Future[string] =
  if not req.send(data):
    let f = newFuture[string]()
    f.fail(newException(IOError, "request not sent: no connection or reply pending"))
    return f
  req.recvReplyAsync(timeoutMs)

proc sendAsync*(req: ReqSocket; data: string): Future[bool] =
  let fut = newFuture[bool]()
  fut.complete(req.send(data))
  fut

proc runAsync*(s: ReqSocket | RepSocket): Future[void] {.async.} =
  await runLoopAsync(s.loop)
