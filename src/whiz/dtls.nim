# Whiz Message Queue — A message queue library implementing ZMTP 3.0 in Nim.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/whiz

## DTLS transport for ZMTP 3.0. Each ZMTP frame travels as DTLS 1.2
## application data over UDP. Frames larger than the link MTU are split
## by powpow into MTU-sized records and reassembled by the zero-copy
## receive path, so any frame size works. Powered by powpow's
## non-blocking DTLS 1.2 implementation (RFC 6347): one UDP socket
## serves all peers, handshakes ride the loop's timer wheel, and servers
## run a stateless HelloVerifyRequest cookie exchange by default.
##
## POSIX only (powpow DTLS raises DtlsError on Windows). NULL mechanism
## only, like the WebSocket transport: the channel itself is encrypted,
## so no ZMTP-level mechanism handshake runs inside it. There is no
## batching or kernel-buffer tuning on datagram sockets; the ZMTP
## greeting is exchanged after the DTLS handshake completes.

import std/[sequtils, strutils]
import powpow/[loop, types]
import powpow/net/dtls
import ./zmtp
import ./asyncutil

export loop, types, dtls, zmtp, asyncutil

when defined(windows):
  ## powpow exposes only the DTLS context constructors on Windows; the
  ## session and server procs below exist so this module compiles there.
  ## Like their powpow counterparts, they raise DtlsError when called.
  proc send*(sess: DtlsSession; data: openArray[byte]): int =
    raise newException(DtlsError, "DTLS is not supported on Windows")

  proc close*(sess: DtlsSession) =
    raise newException(DtlsError, "DTLS is not supported on Windows")

  proc close*(srv: DtlsServer) =
    raise newException(DtlsError, "DTLS is not supported on Windows")

  proc newDtlsServer*(loop: Loop; address: string; port: int;
                      ctx: DtlsContext;
                      onData: proc(sess: DtlsSession;
                                  data: openArray[byte]) {.closure.};
                      onHandshakeDone: proc(sess: DtlsSession) {.closure.} = nil;
                      onClose: proc(sess: DtlsSession) {.closure.} = nil;
                      onError: proc(sess: DtlsSession;
                                   msg: string) {.closure.} = nil;
                      config = defaultDtlsConfig()): DtlsServer =
    raise newException(DtlsError, "DTLS is not supported on Windows")

  proc connectDtls*(loop: Loop; address: string; port: int;
                    ctx: DtlsContext;
                    onData: proc(sess: DtlsSession;
                                data: openArray[byte]) {.closure.} = nil;
                    onHandshakeDone: proc(sess: DtlsSession) {.closure.} = nil;
                    onClose: proc(sess: DtlsSession) {.closure.} = nil;
                    onError: proc(sess: DtlsSession;
                                 msg: string) {.closure.} = nil;
                    config = defaultDtlsConfig()): DtlsSession =
    raise newException(DtlsError, "DTLS is not supported on Windows")

type
  DtlsPeer = ref object
    sess: DtlsSession
    zc: ZmtpConnection
    topics: seq[string] # PUB/SUB subscriptions for this peer

proc newDtlsPeer(sess: DtlsSession; asServer: bool;
                 socketType: string): DtlsPeer =
  let zc = initTunnelConnection(asServer)
  zc.socketType = socketType
  result = DtlsPeer(sess: sess, zc: zc, topics: @[])
  let peer = result
  zc.sendOverride = proc(z: ZmtpConnection; data: openArray[byte]): int =
    peer.sess.send(data)

proc dtlsSendGreeting(peer: DtlsPeer) =
  let g = buildGreeting(peer.zc.asServer, peer.zc.mechanism)
  discard peer.sess.send(g)

proc findPeer(peers: seq[DtlsPeer]; sess: DtlsSession): int =
  for i in 0 ..< peers.len:
    if peers[i].sess == sess: return i
  -1

type
  DtlsSubMessage* = tuple[topic: string, data: string]

# ── DtlsPairSocket ──────────────────────────────────────────────────────────

type
  DtlsPairSocket* = ref object
    loop: Loop
    ownsLoop: bool
    server: DtlsServer
    peer: DtlsPeer
    zc*: ZmtpConnection
    onMessage*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRecv: seq[Future[string]]
    dtlsCertFile, dtlsKeyFile: string
    dtlsVerifyPeer: bool

proc newDtlsPairSocket*(loop: Loop): DtlsPairSocket =
  DtlsPairSocket(loop: loop, ownsLoop: false, dtlsVerifyPeer: true)

proc newDtlsPairSocket*(): DtlsPairSocket =
  ## Creates a DTLS PAIR socket with its own event loop.
  DtlsPairSocket(loop: newLoop(), ownsLoop: true, dtlsVerifyPeer: true)

proc getLoop*(s: DtlsPairSocket): Loop {.inline.} = s.loop
proc run*(s: DtlsPairSocket) {.inline.} = s.loop.run()
proc runOnce*(s: DtlsPairSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: DtlsPairSocket) {.inline.} = s.loop.stop()
proc stopped*(s: DtlsPairSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: DtlsPairSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: DtlsPairSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: DtlsPairSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: DtlsPairSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: DtlsPairSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: DtlsPairSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc setDtlsServer*(s: DtlsPairSocket; certFile, keyFile: string) =
  ## Selects the PEM certificate/key for accepted DTLS sessions. Call
  ## before bind. Raises DtlsError at bind when the pair is invalid.
  s.dtlsCertFile = certFile
  s.dtlsKeyFile = keyFile

proc setDtlsClient*(s: DtlsPairSocket; verifyPeer = true) =
  ## Selects peer verification for outbound DTLS sessions. Call before
  ## connect. Pass verifyPeer=false for self-signed test certificates.
  s.dtlsVerifyPeer = verifyPeer

proc send*(s: DtlsPairSocket; data: string): bool {.discardable.} =
  ## Returns false when the message was not delivered (no session,
  ## handshake incomplete, or the DTLS session is dead).
  if s.zc != nil and s.zc.state == ZmtpEstablished:
    return s.zc.sendMessage(data.toOpenArrayByte(0, data.high))
  false

proc pendingBytes*(s: DtlsPairSocket): int =
  ## Always 0: DTLS datagrams are handed to OpenSSL synchronously,
  ## so no userspace backlog is tracked.
  0

proc sendScratchCap*(s: DtlsPairSocket): int =
  ## Capacity of the per-connection tunnel-framing scratch pool (0 = no session).
  if s.zc != nil: s.zc.sendScratchCap()
  else: 0

proc sendScratchLen*(s: DtlsPairSocket): int =
  if s.zc != nil: s.zc.sendScratchLen()
  else: 0

proc close*(s: DtlsPairSocket) =
  failPendingWith[string](s.pendingRecv, "socket closed while awaiting message")
  if s.peer != nil:
    let peer = s.peer
    s.peer = nil
    s.zc = nil
    if peer.zc.state != ZmtpClosed:
      peer.zc.state = ZmtpClosed
    peer.sess.close()
  if s.server != nil:
    s.server.close()
    s.server = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc wireDtlsPairPeer(s: DtlsPairSocket; peer: DtlsPeer) =
  let self = s
  s.peer = peer
  s.zc = peer.zc
  peer.zc.onReady = proc(zc: ZmtpConnection) =
    if zc.peerSocketType != "PAIR":
      discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
      zc.close()
      peer.sess.close()
  peer.zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
    if self.pendingRecv.len > 0:
      completePendingWith[string](self.pendingRecv, copyBytesToString(data))
    if self.onMessage != nil: self.onMessage(data)

proc dropDtlsPairPeer(s: DtlsPairSocket; sess: DtlsSession) =
  let peer = s.peer
  if peer == nil or peer.sess != sess: return
  s.peer = nil
  s.zc = nil
  if peer.zc.state != ZmtpClosed:
    peer.zc.state = ZmtpClosed
    if s.onClose != nil: s.onClose()

proc dtlsPairSessError(s: DtlsPairSocket; sess: DtlsSession; msg: string) =
  let peer = s.peer
  if peer != nil and peer.sess == sess and peer.zc.onError != nil:
    peer.zc.onError(peer.zc, msg)

proc `bind`*(s: DtlsPairSocket; address: string; port: int) =
  if s.dtlsCertFile.len == 0:
    raise newException(DtlsError,
      "DTLS server certificate not configured (call setDtlsServer before bind)")
  let ctx = newServerDtlsContext(s.dtlsCertFile, s.dtlsKeyFile)
  let self = s
  s.server = newDtlsServer(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess:
        peer.zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      if self.peer != nil:
        sess.close() # exclusive PAIR: only one peer at a time
        return
      let peer = newDtlsPeer(sess, true, "PAIR")
      self.wireDtlsPairPeer(peer)
      dtlsSendGreeting(peer),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.dropDtlsPairPeer(sess),
    onError = proc(sess: DtlsSession; msg: string) {.closure.} =
      self.dtlsPairSessError(sess, msg))

proc connect*(s: DtlsPairSocket; address: string; port: int) =
  let self = s
  if self.peer != nil:
    self.peer.sess.close()
  let ctx = newClientDtlsContext(self.dtlsVerifyPeer)
  let sess = connectDtls(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess:
        peer.zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess:
        dtlsSendGreeting(peer),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.dropDtlsPairPeer(sess),
    onError = proc(sess: DtlsSession; msg: string) {.closure.} =
      self.dtlsPairSessError(sess, msg))
  self.wireDtlsPairPeer(newDtlsPeer(sess, false, "PAIR"))

# ── DtlsPubSocket / DtlsSubSocket ──────────────────────────────────────────

type
  DtlsPubSocket* = ref object
    loop: Loop
    ownsLoop: bool
    server: DtlsServer
    peers: seq[DtlsPeer]
    dtlsCertFile, dtlsKeyFile: string

  DtlsSubSocket* = ref object
    loop: Loop
    ownsLoop: bool
    peers: seq[DtlsPeer]
    subscriptions: seq[string]
    onMessage*: proc(topic: openArray[byte]; data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRecv: seq[Future[DtlsSubMessage]]
    dtlsVerifyPeer: bool

proc newDtlsPubSocket*(loop: Loop): DtlsPubSocket =
  DtlsPubSocket(loop: loop, peers: @[], ownsLoop: false)

proc newDtlsPubSocket*(): DtlsPubSocket =
  ## Creates a DTLS PUB socket with its own event loop. Call bind to listen.
  DtlsPubSocket(loop: newLoop(), peers: @[], ownsLoop: true)

proc newDtlsSubSocket*(loop: Loop): DtlsSubSocket =
  DtlsSubSocket(loop: loop, peers: @[], subscriptions: @[], ownsLoop: false,
                dtlsVerifyPeer: true)

proc newDtlsSubSocket*(): DtlsSubSocket =
  ## Creates a DTLS SUB socket with its own event loop.
  DtlsSubSocket(loop: newLoop(), peers: @[], subscriptions: @[],
                ownsLoop: true, dtlsVerifyPeer: true)

proc getLoop*(s: DtlsPubSocket): Loop {.inline.} = s.loop
proc getLoop*(s: DtlsSubSocket): Loop {.inline.} = s.loop
proc run*(s: DtlsPubSocket) {.inline.} = s.loop.run()
proc run*(s: DtlsSubSocket) {.inline.} = s.loop.run()
proc runOnce*(s: DtlsPubSocket) {.inline.} = s.loop.runOnce()
proc runOnce*(s: DtlsSubSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: DtlsPubSocket) {.inline.} = s.loop.stop()
proc stop*(s: DtlsSubSocket) {.inline.} = s.loop.stop()
proc stopped*(s: DtlsPubSocket): bool {.inline.} = s.loop.stopped()
proc stopped*(s: DtlsSubSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: DtlsPubSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addTimer*(s: DtlsSubSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: DtlsPubSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc addInterval*(s: DtlsSubSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: DtlsPubSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc cancelTimer*(s: DtlsSubSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: DtlsPubSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc pauseTimer*(s: DtlsSubSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: DtlsPubSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc resumeTimer*(s: DtlsSubSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: DtlsPubSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)
proc deferCall*(s: DtlsSubSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc setDtlsServer*(s: DtlsPubSocket; certFile, keyFile: string) =
  ## Selects the PEM certificate/key for accepted DTLS sessions. Call
  ## before bind. Raises DtlsError at bind when the pair is invalid.
  s.dtlsCertFile = certFile
  s.dtlsKeyFile = keyFile

proc setDtlsClient*(s: DtlsSubSocket; verifyPeer = true) =
  ## Selects peer verification for outbound DTLS sessions. Call before
  ## connect. Pass verifyPeer=false for self-signed test certificates.
  s.dtlsVerifyPeer = verifyPeer

proc pendingBytes*(s: DtlsPubSocket): int = 0
  ## Always 0: DTLS datagrams are handed to OpenSSL synchronously,
  ## so no userspace backlog is tracked.

proc pendingBytes*(s: DtlsSubSocket): int = 0
  ## Always 0, see DtlsPubSocket.pendingBytes.

proc close*(s: DtlsPubSocket) =
  let peers = s.peers
  s.peers.setLen(0)
  for peer in peers:
    if peer.zc.state != ZmtpClosed:
      peer.zc.state = ZmtpClosed
    peer.sess.close()
  if s.server != nil:
    s.server.close()
    s.server = nil
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc close*(s: DtlsSubSocket) =
  failPendingWith[DtlsSubMessage](s.pendingRecv, "socket closed while awaiting message")
  let peers = s.peers
  s.peers.setLen(0)
  for peer in peers:
    if peer.zc.state != ZmtpClosed:
      peer.zc.state = ZmtpClosed
    peer.sess.close()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc publish*(s: DtlsPubSocket; data: string): bool {.discardable.} =
  ## Sends to every subscriber with a matching topic. Returns true when no
  ## matching send failed (vacuously true when nothing matched); false means
  ## at least one matched subscriber's DTLS session is dead and that copy was
  ## not delivered.
  result = true
  for peer in s.peers:
    if peer.topics.len > 0:
      for t in peer.topics:
        if t.len == 0 or data.startsWith(t):
          if peer.zc.state != ZmtpEstablished or
              not peer.zc.sendMessage(data.toOpenArrayByte(0, data.high)):
            result = false
          break

proc dropDtlsSubPeer(s: DtlsSubSocket; sess: DtlsSession) =
  let idx = s.peers.findPeer(sess)
  if idx < 0: return
  let peer = s.peers[idx]
  s.peers.delete(idx)
  if peer.zc.state != ZmtpClosed:
    peer.zc.state = ZmtpClosed
    if s.onClose != nil: s.onClose()

proc wireDtlsSubPeer(s: DtlsSubSocket; peer: DtlsPeer) =
  let self = s
  s.peers.add(peer)
  peer.zc.onReady = proc(zc: ZmtpConnection) =
    if zc.peerSocketType != "PUB":
      discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
      zc.close()
      peer.sess.close()
      return
    for topic in self.subscriptions:
      var frame = newSeq[byte](1 + topic.len)
      frame[0] = 1
      if topic.len > 0:
        copyMem(addr frame[1], addr topic[0], topic.len)
      discard zc.sendCommand("SUBSCRIBE", frame)
  peer.zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
    if self.pendingRecv.len > 0:
      let s = copyBytesToString(data)
      completePendingWith[DtlsSubMessage](self.pendingRecv, (topic: s, data: s))
    if self.onMessage != nil:
      self.onMessage(data, data)

proc `bind`*(s: DtlsPubSocket; address: string; port: int) =
  if s.dtlsCertFile.len == 0:
    raise newException(DtlsError,
      "DTLS server certificate not configured (call setDtlsServer before bind)")
  let ctx = newServerDtlsContext(s.dtlsCertFile, s.dtlsKeyFile)
  let self = s
  s.server = newDtlsServer(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        self.peers[idx].zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      if self.peers.findPeer(sess) >= 0: return
      let peer = newDtlsPeer(sess, true, "PUB")
      self.peers.add(peer)
      peer.zc.onReady = proc(zc: ZmtpConnection) =
        if zc.peerSocketType != "SUB":
          discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
          zc.close()
          peer.sess.close()
      peer.zc.onSubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
        let t = newString(topic.len)
        if topic.len > 0:
          copyMem(addr t[0], addr topic[0], topic.len)
        if t notin peer.topics:
          peer.topics.add(t)
      peer.zc.onUnsubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
        let t = newString(topic.len)
        if topic.len > 0:
          copyMem(addr t[0], addr topic[0], topic.len)
        peer.topics.keepItIf(it != t)
      dtlsSendGreeting(peer),
    onClose = proc(sess: DtlsSession) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx < 0: return
      let peer = self.peers[idx]
      self.peers.delete(idx)
      if peer.zc.state != ZmtpClosed:
        peer.zc.state = ZmtpClosed)

proc connect*(s: DtlsSubSocket; address: string; port: int) =
  let self = s
  let ctx = newClientDtlsContext(self.dtlsVerifyPeer)
  let sess = connectDtls(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        self.peers[idx].zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        dtlsSendGreeting(self.peers[idx]),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.dropDtlsSubPeer(sess),
    onError = proc(sess: DtlsSession; msg: string) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0 and self.peers[idx].zc.onError != nil:
        self.peers[idx].zc.onError(self.peers[idx].zc, msg))
  self.wireDtlsSubPeer(newDtlsPeer(sess, false, "SUB"))

proc subscribe*(s: DtlsSubSocket; topic: string) =
  if topic notin s.subscriptions:
    s.subscriptions.add(topic)
  for peer in s.peers:
    if peer.zc.state == ZmtpEstablished:
      var frame = newSeq[byte](1 + topic.len)
      frame[0] = 1
      if topic.len > 0:
        copyMem(addr frame[1], addr topic[0], topic.len)
      discard peer.zc.sendCommand("SUBSCRIBE", frame)

proc unsubscribe*(s: DtlsSubSocket; topic: string) =
  s.subscriptions.keepItIf(it != topic)
  for peer in s.peers:
    if peer.zc.state == ZmtpEstablished:
      var frame = newSeq[byte](1 + topic.len)
      frame[0] = 0
      if topic.len > 0:
        copyMem(addr frame[1], addr topic[0], topic.len)
      discard peer.zc.sendCommand("UNSUBSCRIBE", frame)

# ── DtlsReqSocket / DtlsRepSocket ──────────────────────────────────────────

type
  DtlsReqSocket* = ref object
    loop: Loop
    ownsLoop: bool
    peer: DtlsPeer
    zc*: ZmtpConnection
    waiting: bool
    onReply*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingReply: Future[string]
    dtlsVerifyPeer: bool

  DtlsRepSocket* = ref object
    loop: Loop
    ownsLoop: bool
    server: DtlsServer
    peer: DtlsPeer
    zc*: ZmtpConnection
    hasRequest: bool
    onRequest*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRequest: seq[Future[string]]
    dtlsCertFile, dtlsKeyFile: string

proc newDtlsReqSocket*(loop: Loop): DtlsReqSocket =
  DtlsReqSocket(loop: loop, ownsLoop: false, dtlsVerifyPeer: true)

proc newDtlsReqSocket*(): DtlsReqSocket =
  ## Creates a DTLS REQ socket with its own event loop.
  DtlsReqSocket(loop: newLoop(), ownsLoop: true, dtlsVerifyPeer: true)

proc newDtlsRepSocket*(loop: Loop): DtlsRepSocket =
  DtlsRepSocket(loop: loop, ownsLoop: false)

proc newDtlsRepSocket*(): DtlsRepSocket =
  ## Creates a DTLS REP socket with its own event loop. Call bind to listen.
  DtlsRepSocket(loop: newLoop(), ownsLoop: true)

proc getLoop*(s: DtlsReqSocket): Loop {.inline.} = s.loop
proc getLoop*(s: DtlsRepSocket): Loop {.inline.} = s.loop
proc run*(s: DtlsReqSocket) {.inline.} = s.loop.run()
proc run*(s: DtlsRepSocket) {.inline.} = s.loop.run()
proc runOnce*(s: DtlsReqSocket) {.inline.} = s.loop.runOnce()
proc runOnce*(s: DtlsRepSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: DtlsReqSocket) {.inline.} = s.loop.stop()
proc stop*(s: DtlsRepSocket) {.inline.} = s.loop.stop()
proc stopped*(s: DtlsReqSocket): bool {.inline.} = s.loop.stopped()
proc stopped*(s: DtlsRepSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: DtlsReqSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addTimer*(s: DtlsRepSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: DtlsReqSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc addInterval*(s: DtlsRepSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: DtlsReqSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc cancelTimer*(s: DtlsRepSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: DtlsReqSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc pauseTimer*(s: DtlsRepSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: DtlsReqSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc resumeTimer*(s: DtlsRepSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: DtlsReqSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)
proc deferCall*(s: DtlsRepSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc setDtlsServer*(s: DtlsRepSocket; certFile, keyFile: string) =
  ## Selects the PEM certificate/key for accepted DTLS sessions. Call
  ## before bind. Raises DtlsError at bind when the pair is invalid.
  s.dtlsCertFile = certFile
  s.dtlsKeyFile = keyFile

proc setDtlsClient*(s: DtlsReqSocket; verifyPeer = true) =
  ## Selects peer verification for outbound DTLS sessions. Call before
  ## connect. Pass verifyPeer=false for self-signed test certificates.
  s.dtlsVerifyPeer = verifyPeer

proc pendingBytes*(s: DtlsReqSocket): int = 0
  ## Always 0: DTLS datagrams are handed to OpenSSL synchronously,
  ## so no userspace backlog is tracked.

proc pendingBytes*(s: DtlsRepSocket): int = 0
  ## Always 0, see DtlsReqSocket.pendingBytes.

proc send*(s: DtlsReqSocket; data: string): bool {.discardable.} =
  ## Returns false when no request was sent (no session, not established,
  ## a reply is still pending, or the DTLS session is dead).
  if s.zc != nil and s.zc.state == ZmtpEstablished and not s.waiting:
    s.waiting = true
    if s.zc.sendMessage(data.toOpenArrayByte(0, data.high)):
      return true
    s.waiting = false
  false

proc send*(s: DtlsRepSocket; data: string): bool {.discardable.} =
  ## Returns false when no reply was sent (no session, not established,
  ## no pending request, or the DTLS session is dead).
  if s.zc != nil and s.zc.state == ZmtpEstablished and s.hasRequest:
    s.hasRequest = false
    if s.zc.sendMessage(data.toOpenArrayByte(0, data.high)):
      return true
    s.hasRequest = true
  false

proc close*(s: DtlsReqSocket) =
  if s.pendingReply != nil and not s.pendingReply.finished:
    s.pendingReply.fail(newException(WhizClosedError, "socket closed while awaiting reply"))
  s.pendingReply = nil
  if s.peer != nil:
    let peer = s.peer
    s.peer = nil
    s.zc = nil
    if peer.zc.state != ZmtpClosed:
      peer.zc.state = ZmtpClosed
    peer.sess.close()
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc close*(s: DtlsRepSocket) =
  failPendingWith[string](s.pendingRequest, "socket closed while awaiting request")
  if s.peer != nil:
    let peer = s.peer
    s.peer = nil
    s.zc = nil
    if peer.zc.state != ZmtpClosed:
      peer.zc.state = ZmtpClosed
    peer.sess.close()
  if s.server != nil:
    s.server.close()
    s.server = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc wireDtlsReqPeer(s: DtlsReqSocket; peer: DtlsPeer) =
  let self = s
  s.peer = peer
  s.zc = peer.zc
  peer.zc.onReady = proc(zc: ZmtpConnection) =
    if zc.peerSocketType != "REP":
      discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
      zc.close()
      peer.sess.close()
  peer.zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
    self.waiting = false
    if self.pendingReply != nil and not self.pendingReply.finished:
      self.pendingReply.complete(copyBytesToString(data))
      self.pendingReply = nil
    if self.onReply != nil:
      self.onReply(data)

proc dropDtlsReqPeer(s: DtlsReqSocket; sess: DtlsSession) =
  let peer = s.peer
  if peer == nil or peer.sess != sess: return
  s.peer = nil
  s.zc = nil
  if peer.zc.state != ZmtpClosed:
    peer.zc.state = ZmtpClosed
    if s.pendingReply != nil and not s.pendingReply.finished:
      s.pendingReply.fail(newException(WhizClosedError, "connection closed while awaiting reply"))
      s.pendingReply = nil
    if s.onClose != nil: s.onClose()

proc dropDtlsRepPeer(s: DtlsRepSocket; sess: DtlsSession) =
  let peer = s.peer
  if peer == nil or peer.sess != sess: return
  s.peer = nil
  s.zc = nil
  if peer.zc.state != ZmtpClosed:
    peer.zc.state = ZmtpClosed
    if s.onClose != nil: s.onClose()

proc connect*(s: DtlsReqSocket; address: string; port: int) =
  let self = s
  if self.peer != nil:
    self.peer.sess.close()
  let ctx = newClientDtlsContext(self.dtlsVerifyPeer)
  let sess = connectDtls(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess:
        peer.zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess:
        dtlsSendGreeting(peer),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.dropDtlsReqPeer(sess),
    onError = proc(sess: DtlsSession; msg: string) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess and peer.zc.onError != nil:
        peer.zc.onError(peer.zc, msg))
  self.wireDtlsReqPeer(newDtlsPeer(sess, false, "REQ"))

proc `bind`*(s: DtlsRepSocket; address: string; port: int) =
  if s.dtlsCertFile.len == 0:
    raise newException(DtlsError,
      "DTLS server certificate not configured (call setDtlsServer before bind)")
  let ctx = newServerDtlsContext(s.dtlsCertFile, s.dtlsKeyFile)
  let self = s
  s.server = newDtlsServer(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess:
        peer.zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      if self.peer != nil:
        sess.close() # exclusive REP: only one peer at a time
        return
      let peer = newDtlsPeer(sess, true, "REP")
      self.peer = peer
      self.zc = peer.zc
      peer.zc.onReady = proc(zc: ZmtpConnection) =
        if zc.peerSocketType != "REQ":
          discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
          zc.close()
          peer.sess.close()
      peer.zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
        if not self.hasRequest:
          self.hasRequest = true
          if self.pendingRequest.len > 0:
            completePendingWith[string](self.pendingRequest, copyBytesToString(data))
          if self.onRequest != nil:
            self.onRequest(data)
      dtlsSendGreeting(peer),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.dropDtlsRepPeer(sess),
    onError = proc(sess: DtlsSession; msg: string) {.closure.} =
      let peer = self.peer
      if peer != nil and peer.sess == sess and peer.zc.onError != nil:
        peer.zc.onError(peer.zc, msg))

# ── DtlsPushSocket / DtlsPullSocket ─────────────────────────────────────────

type
  DtlsPushSocket* = ref object
    loop: Loop
    ownsLoop: bool
    server: DtlsServer
    peers: seq[DtlsPeer]
    rrIndex: int
    onClose*: proc() {.closure.}
    dtlsCertFile, dtlsKeyFile: string
    dtlsVerifyPeer: bool

  DtlsPullSocket* = ref object
    loop: Loop
    ownsLoop: bool
    server: DtlsServer
    peers: seq[DtlsPeer]
    onMessage*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRecv: seq[Future[string]]
    dtlsCertFile, dtlsKeyFile: string
    dtlsVerifyPeer: bool

proc newDtlsPushSocket*(loop: Loop): DtlsPushSocket =
  DtlsPushSocket(loop: loop, peers: @[], rrIndex: 0, ownsLoop: false,
                 dtlsVerifyPeer: true)

proc newDtlsPushSocket*(): DtlsPushSocket =
  ## Creates a DTLS PUSH socket with its own event loop.
  DtlsPushSocket(loop: newLoop(), peers: @[], rrIndex: 0, ownsLoop: true,
                 dtlsVerifyPeer: true)

proc newDtlsPullSocket*(loop: Loop): DtlsPullSocket =
  DtlsPullSocket(loop: loop, peers: @[], ownsLoop: false,
                 dtlsVerifyPeer: true)

proc newDtlsPullSocket*(): DtlsPullSocket =
  ## Creates a DTLS PULL socket with its own event loop.
  DtlsPullSocket(loop: newLoop(), peers: @[], ownsLoop: true,
                 dtlsVerifyPeer: true)

proc getLoop*(s: DtlsPushSocket): Loop {.inline.} = s.loop
proc getLoop*(s: DtlsPullSocket): Loop {.inline.} = s.loop
proc run*(s: DtlsPushSocket) {.inline.} = s.loop.run()
proc run*(s: DtlsPullSocket) {.inline.} = s.loop.run()
proc runOnce*(s: DtlsPushSocket) {.inline.} = s.loop.runOnce()
proc runOnce*(s: DtlsPullSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: DtlsPushSocket) {.inline.} = s.loop.stop()
proc stop*(s: DtlsPullSocket) {.inline.} = s.loop.stop()
proc stopped*(s: DtlsPushSocket): bool {.inline.} = s.loop.stopped()
proc stopped*(s: DtlsPullSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: DtlsPushSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addTimer*(s: DtlsPullSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: DtlsPushSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc addInterval*(s: DtlsPullSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: DtlsPushSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc cancelTimer*(s: DtlsPullSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: DtlsPushSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc pauseTimer*(s: DtlsPullSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: DtlsPushSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc resumeTimer*(s: DtlsPullSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: DtlsPushSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)
proc deferCall*(s: DtlsPullSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc setDtlsServer*(s: DtlsPushSocket | DtlsPullSocket; certFile, keyFile: string) =
  ## Selects the PEM certificate/key for accepted DTLS sessions. Call
  ## before bind. Raises DtlsError at bind when the pair is invalid.
  s.dtlsCertFile = certFile
  s.dtlsKeyFile = keyFile

proc setDtlsClient*(s: DtlsPushSocket | DtlsPullSocket; verifyPeer = true) =
  ## Selects peer verification for outbound DTLS sessions. Call before
  ## connect. Pass verifyPeer=false for self-signed test certificates.
  s.dtlsVerifyPeer = verifyPeer

proc pendingBytes*(s: DtlsPushSocket): int = 0
  ## Always 0: DTLS datagrams are handed to OpenSSL synchronously,
  ## so no userspace backlog is tracked.

proc pendingBytes*(s: DtlsPullSocket): int = 0
  ## Always 0, see DtlsPushSocket.pendingBytes.

proc send*(s: DtlsPushSocket; data: string): bool {.discardable.} =
  ## Round-robins to the next connected PULL. Returns false when nothing was
  ## sent (no workers, or the selected worker's DTLS session is not ready).
  if s.peers.len == 0: return false
  if s.rrIndex >= s.peers.len: s.rrIndex = 0
  let idx = s.rrIndex
  s.rrIndex = (s.rrIndex + 1) mod s.peers.len
  let peer = s.peers[idx]
  if peer.zc.state == ZmtpEstablished:
    return peer.zc.sendMessage(data.toOpenArrayByte(0, data.high))
  false

proc send*(s: DtlsPullSocket; data: string): bool {.discardable.} =
  ## Sends to the most recently connected PUSH peer. Returns false when
  ## nothing was sent (no peers, or that peer's DTLS session is not ready).
  if s.peers.len == 0: return false
  let peer = s.peers[^1]
  if peer.zc.state == ZmtpEstablished:
    return peer.zc.sendMessage(data.toOpenArrayByte(0, data.high))
  false

proc close*(s: DtlsPushSocket) =
  let peers = s.peers
  s.peers.setLen(0)
  for peer in peers:
    if peer.zc.state != ZmtpClosed:
      peer.zc.state = ZmtpClosed
    peer.sess.close()
  if s.server != nil:
    s.server.close()
    s.server = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc close*(s: DtlsPullSocket) =
  failPendingWith[string](s.pendingRecv, "socket closed while awaiting message")
  let peers = s.peers
  s.peers.setLen(0)
  for peer in peers:
    if peer.zc.state != ZmtpClosed:
      peer.zc.state = ZmtpClosed
    peer.sess.close()
  if s.server != nil:
    s.server.close()
    s.server = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc dropDtlsPushPullPeer(peers: var seq[DtlsPeer]; sess: DtlsSession;
                          fireClose: proc()) =
  let idx = peers.findPeer(sess)
  if idx < 0: return
  let peer = peers[idx]
  peers.delete(idx)
  if peer.zc.state != ZmtpClosed:
    peer.zc.state = ZmtpClosed
    if peers.len == 0 and fireClose != nil:
      fireClose()

proc wireDtlsPushPeer(s: DtlsPushSocket; peer: DtlsPeer) =
  s.peers.add(peer)
  peer.zc.onReady = proc(zc: ZmtpConnection) =
    if zc.peerSocketType != "PULL":
      discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
      zc.close()
      peer.sess.close()

proc wireDtlsPullPeer(s: DtlsPullSocket; peer: DtlsPeer) =
  let self = s
  s.peers.add(peer)
  peer.zc.onReady = proc(zc: ZmtpConnection) =
    if zc.peerSocketType != "PUSH":
      discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
      zc.close()
      peer.sess.close()
  peer.zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
    if self.pendingRecv.len > 0:
      completePendingWith[string](self.pendingRecv, copyBytesToString(data))
    if self.onMessage != nil:
      self.onMessage(data)

proc `bind`*(s: DtlsPushSocket; address: string; port: int) =
  if s.dtlsCertFile.len == 0:
    raise newException(DtlsError,
      "DTLS server certificate not configured (call setDtlsServer before bind)")
  let ctx = newServerDtlsContext(s.dtlsCertFile, s.dtlsKeyFile)
  let self = s
  s.server = newDtlsServer(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        self.peers[idx].zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      if self.peers.findPeer(sess) >= 0: return
      let peer = newDtlsPeer(sess, true, "PUSH")
      self.wireDtlsPushPeer(peer)
      dtlsSendGreeting(peer),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.peers.dropDtlsPushPullPeer(sess, self.onClose))

proc connect*(s: DtlsPushSocket; address: string; port: int) =
  let self = s
  let ctx = newClientDtlsContext(self.dtlsVerifyPeer)
  let sess = connectDtls(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        self.peers[idx].zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        dtlsSendGreeting(self.peers[idx]),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.peers.dropDtlsPushPullPeer(sess, self.onClose),
    onError = proc(sess: DtlsSession; msg: string) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0 and self.peers[idx].zc.onError != nil:
        self.peers[idx].zc.onError(self.peers[idx].zc, msg))
  self.wireDtlsPushPeer(newDtlsPeer(sess, false, "PUSH"))

proc `bind`*(s: DtlsPullSocket; address: string; port: int) =
  if s.dtlsCertFile.len == 0:
    raise newException(DtlsError,
      "DTLS server certificate not configured (call setDtlsServer before bind)")
  let ctx = newServerDtlsContext(s.dtlsCertFile, s.dtlsKeyFile)
  let self = s
  s.server = newDtlsServer(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        self.peers[idx].zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      if self.peers.findPeer(sess) >= 0: return
      let peer = newDtlsPeer(sess, true, "PULL")
      self.wireDtlsPullPeer(peer)
      dtlsSendGreeting(peer),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.peers.dropDtlsPushPullPeer(sess, self.onClose))

proc connect*(s: DtlsPullSocket; address: string; port: int) =
  let self = s
  let ctx = newClientDtlsContext(self.dtlsVerifyPeer)
  let sess = connectDtls(s.loop, address, port, ctx,
    onData = proc(sess: DtlsSession; data: openArray[byte]) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        self.peers[idx].zc.feed(data),
    onHandshakeDone = proc(sess: DtlsSession) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0:
        dtlsSendGreeting(self.peers[idx]),
    onClose = proc(sess: DtlsSession) {.closure.} =
      self.peers.dropDtlsPushPullPeer(sess, self.onClose),
    onError = proc(sess: DtlsSession; msg: string) {.closure.} =
      let idx = self.peers.findPeer(sess)
      if idx >= 0 and self.peers[idx].zc.onError != nil:
        self.peers[idx].zc.onError(self.peers[idx].zc, msg))
  self.wireDtlsPullPeer(newDtlsPeer(sess, false, "PULL"))

# ── Async API ─────────────────────────────────────────────────────────────────

proc recvAsync*(s: DtlsPairSocket; timeoutMs: int = -1): Future[string] =
  ## Awaitable receive of the next DTLS PAIR message. Coexists with `onMessage`;
  ## the payload is copied to an owned string before the future completes.
  let fut = newTrackedFuture[string](s.loop)
  s.pendingRecv.add(fut)
  let tid = armTimeoutFor[string](s.loop, fut, timeoutMs)
  cancelTimeoutFor[string](s.loop, tid, fut)
  ensurePump[string](s.loop, fut)
  fut

proc sendAsync*(s: DtlsPairSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `send` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: DtlsPairSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvAsync*(s: DtlsSubSocket; timeoutMs: int = -1): Future[DtlsSubMessage] =
  ## Awaitable receive of the next DTLS SUB message. Coexists with `onMessage`;
  ## the payload is copied to an owned string before the future completes.
  ## Topic equals data (single frame); use prefix matching for filtering.
  let fut = newTrackedFuture[DtlsSubMessage](s.loop)
  s.pendingRecv.add(fut)
  let tid = armTimeoutFor[DtlsSubMessage](s.loop, fut, timeoutMs)
  cancelTimeoutFor[DtlsSubMessage](s.loop, tid, fut)
  ensurePump[DtlsSubMessage](s.loop, fut)
  fut

proc runAsync*(s: DtlsSubSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc sendAsync*(s: DtlsPubSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `publish` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.publish(data))
  fut

proc publishAsync*(s: DtlsPubSocket; data: string): Future[bool] =
  ## Naming-symmetry alias for `sendAsync`; publishes `data` to subscribers.
  let fut = newFuture[bool]()
  fut.complete(s.publish(data))
  fut

proc runAsync*(s: DtlsPubSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvReplyAsync*(s: DtlsReqSocket; timeoutMs: int = -1): Future[string] =
  if s.pendingReply != nil and not s.pendingReply.finished:
    let f = newFuture[string]()
    f.fail(newException(ValueError, "concurrent recvReplyAsync not supported"))
    return f
  let fut = newTrackedFuture[string](s.loop)
  s.pendingReply = fut
  let tid = armTimeoutFor[string](s.loop, fut, timeoutMs)
  cancelTimeoutFor[string](s.loop, tid, fut)
  ensurePump[string](s.loop, fut)
  fut

proc requestAsync*(s: DtlsReqSocket; data: string;
    timeoutMs: int = -1): Future[string] =
  if not s.send(data):
    let f = newFuture[string]()
    f.fail(newException(IOError, "request not sent: no session or reply pending"))
    return f
  s.recvReplyAsync(timeoutMs)

proc sendAsync*(s: DtlsReqSocket; data: string): Future[bool] =
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: DtlsReqSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvRequestAsync*(s: DtlsRepSocket; timeoutMs: int = -1): Future[string] =
  let fut = newTrackedFuture[string](s.loop)
  s.pendingRequest.add(fut)
  let tid = armTimeoutFor[string](s.loop, fut, timeoutMs)
  cancelTimeoutFor[string](s.loop, tid, fut)
  ensurePump[string](s.loop, fut)
  fut

proc replyAsync*(s: DtlsRepSocket; data: string): Future[bool] =
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: DtlsRepSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc sendAsync*(s: DtlsPushSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `send` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: DtlsPushSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvAsync*(s: DtlsPullSocket; timeoutMs: int = -1): Future[string] =
  ## Awaitable receive of the next DTLS PULL message. Coexists with `onMessage`;
  ## the payload is copied to an owned string before the future completes.
  let fut = newTrackedFuture[string](s.loop)
  s.pendingRecv.add(fut)
  let tid = armTimeoutFor[string](s.loop, fut, timeoutMs)
  cancelTimeoutFor[string](s.loop, tid, fut)
  ensurePump[string](s.loop, fut)
  fut

proc sendAsync*(s: DtlsPullSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `send` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: DtlsPullSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)
