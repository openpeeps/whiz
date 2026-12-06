# Whiz Message Queue — A message queue library implementing ZMTP 3.0 in Nim.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/whiz

## WebSocket transport for ZMTP 3.0. Maps each ZMTP frame to a single WebSocket
## binary message. Powered by powpow's RFC 6455 WebSocket implementation
## (role-aware masking, handshake timeouts, and native `connectWs` client).

import std/[sequtils, strutils]
import powpow/[loop, types, net/tcp, proto/ws]
import ./zmtp
import ./asyncutil
export loop, types, tcp, ws, zmtp, asyncutil

type
  WsTransportOptions* = object
    ## Optional WebSocket transport tuning. All fields have safe defaults
    ## matching the previous behaviour (no compression, no keepalive pings).
    permessageDeflate*: bool  ## Negotiate RFC 7692 deflate when peer offers it
    pingIntervalMs*: int      ## Server/client keepalive ping interval (0 = off)
    maxFrameSize*: int        ## Max WS frame payload; 0 means powpow default
    idleTimeoutMs*: int       ## Client idle timeout after upgrade (0 = off)

proc defaultWsOptions*(): WsTransportOptions =
  WsTransportOptions(permessageDeflate: false, pingIntervalMs: 0,
                     maxFrameSize: DefaultMaxFrameSize, idleTimeoutMs: 0)

proc newWsServerWithOpts*(loop: Loop; opts: WsTransportOptions): WsServer =
  let maxF = if opts.maxFrameSize > 0: opts.maxFrameSize else: DefaultMaxFrameSize
  newWsServer(loop, maxFrameSize = maxF,
              pingIntervalMs = opts.pingIntervalMs,
              permessageDeflate = opts.permessageDeflate)

# ── ZMTP ↔ WebSocket bridge ──────────────────────────────────────────────────

proc wsBridge(zc: ZmtpConnection, ws: WsConnection) =
  ## Tunnels ZMTP frames through a WebSocket binary-message pipe.
  zc.sendOverride = proc(zc: ZmtpConnection; data: openArray[byte]): int =
    if ws.conn.state != Connected: return -1
    ws.sendBinary(data)
    data.len
  ws.onMessage = proc(ws: WsConnection; kind: WsFrameKind; data: openArray[byte]) =
    if kind == wsBinary:
      zc.feed(data)
  ws.onClose = proc(ws: WsConnection; code: int; reason: string) =
    if zc.state != ZmtpClosed:
      zc.state = ZmtpClosed
      if zc.onClose != nil:
        zc.onClose(zc)

proc wsSendGreeting(zc: ZmtpConnection, ws: WsConnection) =
  let greeting = buildGreeting(zc.asServer, zc.mechanism)
  ws.sendBinary(greeting)

# ── WsPairSocket ──────────────────────────────────────────────────────────────

type
  WsPairSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    wss: WsServer
    ws: WsConnection
    zc: ZmtpConnection
    conn: Connection
    onMessage*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRecv: seq[Future[string]]

proc newWsPairSocket*(loop: Loop): WsPairSocket =
  WsPairSocket(loop: loop, ownsLoop: false)

proc newWsPairSocket*(): WsPairSocket =
  ## Creates a WS PAIR socket with its own event loop.
  WsPairSocket(loop: newLoop(), ownsLoop: true)


proc getLoop*(s: WsPairSocket): Loop {.inline.} = s.loop
proc run*(s: WsPairSocket) {.inline.} = s.loop.run()
proc runOnce*(s: WsPairSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: WsPairSocket) {.inline.} = s.loop.stop()
proc stopped*(s: WsPairSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: WsPairSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: WsPairSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: WsPairSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: WsPairSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: WsPairSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: WsPairSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)
proc send*(s: WsPairSocket; data: string): bool {.discardable.} =
  if s.zc != nil and s.zc.state == ZmtpEstablished:
    return s.zc.sendMessage(data.toOpenArrayByte(0, data.high))
  false

proc close*(s: WsPairSocket) =
  failPendingWith[string](s.pendingRecv, "socket closed while awaiting message")
  if s.zc != nil:
    s.zc.close()
    s.zc = nil
  if s.wss != nil:
    s.wss.close()
    s.wss = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc setBatching*(s: WsPairSocket; on: bool = true) =
  ## Coalesces sends into bulk writes. Enable for floods.
  s.batchWrites = on
  if s.zc != nil: s.zc.conn.setBatching(on)

proc setSendBufferSize*(s: WsPairSocket; bytes: int) =
  ## Hints the kernel send-buffer size for current and future connections.
  s.sndBufSize = bytes
  if s.zc != nil: s.zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: WsPairSocket; bytes: int) =
  ## Hints the kernel receive-buffer size for current and future connections.
  s.rcvBufSize = bytes
  if s.zc != nil: s.zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: WsPairSocket): int =
  ## Bytes queued in the underlying WS/TCP write buffers (0 = drained).
  if s.ws != nil: s.ws.pendingBytes()
  elif s.zc != nil: s.zc.pendingBytes()
  else: 0

proc sendScratchCap*(s: WsPairSocket): int =
  ## Capacity of the per-connection WS-framing scratch pool (0 = no session).
  if s.zc != nil: s.zc.sendScratchCap()
  else: 0

proc sendScratchLen*(s: WsPairSocket): int =
  if s.zc != nil: s.zc.sendScratchLen()
  else: 0

proc `bind`*(s: WsPairSocket; address: string; port: int;
             opts: WsTransportOptions = defaultWsOptions()) =
  s.wss = newWsServerWithOpts(s.loop, opts)
  s.wss.onOpen do (ws: WsConnection):
    if s.zc != nil:
      ws.closeWs(1000, "Only one connection allowed")
      return
    let zc = initZmtpConnection(ws.conn, asServer = true, "NULL", skipGreeting = true)
    applyConnOpts(s, zc)
    zc.socketType = "PAIR"
    ws.conn.data = cast[pointer](zc)
    s.ws = ws
    s.zc = zc
    wsBridge(zc, ws)
    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "PAIR":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        s.zc = nil
        s.ws = nil
    zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      if s.pendingRecv.len > 0:
        completePendingWith[string](s.pendingRecv, copyBytesToString(data))
      if s.onMessage != nil: s.onMessage(data)
    zc.onClose = proc(zc: ZmtpConnection) =
      s.zc = nil
      s.ws = nil
      if s.onClose != nil: s.onClose()
    wsSendGreeting(zc, ws)
  s.wss.listen(address, port)

proc connect*(s: WsPairSocket; address: string; port: int; path: string = "/";
              opts: WsTransportOptions = defaultWsOptions()) =
  let self = s
  let maxF = if opts.maxFrameSize > 0: opts.maxFrameSize else: DefaultMaxFrameSize
  discard connectWs(s.loop, address, port, path,
    onOpen = proc(ws: WsConnection) {.closure.} =
      if self.zc != nil:
        ws.closeWs(1000, "Only one connection allowed")
        return
      let zc = initZmtpConnection(ws.conn, asServer = false, "NULL", skipGreeting = true)
      applyConnOpts(self, zc)
      zc.socketType = "PAIR"
      self.ws = ws
      self.conn = ws.conn
      self.zc = zc
      wsBridge(zc, ws)
      zc.onReady = proc(zc: ZmtpConnection) {.closure.} =
        if zc.peerSocketType != "PAIR":
          discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
          zc.close()
          self.zc = nil
          self.ws = nil
      zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) {.closure.} =
        if self.pendingRecv.len > 0:
          completePendingWith[string](self.pendingRecv, copyBytesToString(data))
        if self.onMessage != nil: self.onMessage(data)
      zc.onClose = proc(zc: ZmtpConnection) {.closure.} =
        self.zc = nil
        self.ws = nil
        if self.onClose != nil: self.onClose()
      wsSendGreeting(zc, ws),
    onClose = proc(ws: WsConnection; code: int; reason: string) {.closure.} =
      # With an established session the bridge's ws.onClose already drove
      # zc.onClose (which fired the user callback). A death before onOpen
      # means no session ever existed — surface it directly.
      if self.zc == nil and self.onClose != nil:
        self.onClose(),
    onError = proc(ws: WsConnection; err: string) {.closure.} =
      if self.zc != nil and self.zc.onError != nil:
        self.zc.onError(self.zc, err),
    maxFrameSize = maxF,
    pingIntervalMs = opts.pingIntervalMs,
    idleTimeoutMs = opts.idleTimeoutMs,
    permessageDeflate = opts.permessageDeflate)

# ── WsPubSocket ───────────────────────────────────────────────────────────────

type
  WsSubscriber* = ref object
    zc: ZmtpConnection
    ws: WsConnection
    topics: seq[string]

  WsPubSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    wss: WsServer
    subs: seq[WsSubscriber]

proc newWsPubSocket*(loop: Loop): WsPubSocket =
  WsPubSocket(loop: loop, subs: @[], ownsLoop: false)

proc newWsPubSocket*(): WsPubSocket =
  WsPubSocket(loop: newLoop(), subs: @[], ownsLoop: true)

proc getLoop*(s: WsPubSocket): Loop {.inline.} = s.loop
proc run*(s: WsPubSocket) {.inline.} = s.loop.run()
proc runOnce*(s: WsPubSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: WsPubSocket) {.inline.} = s.loop.stop()
proc stopped*(s: WsPubSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: WsPubSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: WsPubSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: WsPubSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: WsPubSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: WsPubSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: WsPubSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc close*(s: WsPubSocket) =
  for sub in s.subs:
    sub.zc.close()
  s.subs.setLen(0)
  if s.wss != nil:
    s.wss.close()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc publish*(s: WsPubSocket; data: string): bool {.discardable.} =
  result = true
  for sub in s.subs:
    if sub.topics.len > 0:
      for t in sub.topics:
        if t.len == 0 or data.startsWith(t):
          if not sub.zc.sendMessage(data.toOpenArrayByte(0, data.high)):
            result = false
          break

proc setBatching*(s: WsPubSocket; on: bool = true) =
  s.batchWrites = on
  for sub in s.subs:
    if sub.zc != nil: sub.zc.conn.setBatching(on)

proc setSendBufferSize*(s: WsPubSocket; bytes: int) =
  s.sndBufSize = bytes
  for sub in s.subs:
    if sub.zc != nil: sub.zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: WsPubSocket; bytes: int) =
  s.rcvBufSize = bytes
  for sub in s.subs:
    if sub.zc != nil: sub.zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: WsPubSocket): int =
  var total = 0
  for sub in s.subs:
    if sub.ws != nil: total += sub.ws.pendingBytes()
  total

proc `bind`*(s: WsPubSocket; address: string; port: int;
             opts: WsTransportOptions = defaultWsOptions()) =
  s.wss = newWsServerWithOpts(s.loop, opts)
  s.wss.onOpen do (ws: WsConnection):
    let zc = initZmtpConnection(ws.conn, asServer = true, "NULL", skipGreeting = true)
    applyConnOpts(s, zc)
    zc.socketType = "PUB"
    ws.conn.data = cast[pointer](zc)
    wsBridge(zc, ws)
    var sub = WsSubscriber(zc: zc, ws: ws, topics: @[])
    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "SUB":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        s.subs.keepItIf(it != sub)
    zc.onSubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
      let topicStr = newString(topic.len)
      if topic.len > 0:
        copyMem(addr topicStr[0], addr topic[0], topic.len)
      if topicStr notin sub.topics:
        sub.topics.add(topicStr)
    zc.onUnsubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
      let topicStr = newString(topic.len)
      if topic.len > 0:
        copyMem(addr topicStr[0], addr topic[0], topic.len)
      sub.topics.keepItIf(it != topicStr)
    zc.onClose = proc(zc: ZmtpConnection) =
      s.subs.keepItIf(it != sub)
    s.subs.add(sub)
    wsSendGreeting(zc, ws)
  s.wss.listen(address, port)

# ── WsSubSocket ───────────────────────────────────────────────────────────────

type
  SubMessage* = tuple[topic: string, data: string]

  WsSubSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    ws: seq[WsConnection]
    zcs: seq[ZmtpConnection]
    subscriptions: seq[string]
    onMessage*: proc(topic: openArray[byte]; data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRecv: seq[Future[SubMessage]]

proc newWsSubSocket*(loop: Loop): WsSubSocket =
  WsSubSocket(loop: loop, ws: @[], zcs: @[], subscriptions: @[], ownsLoop: false)

proc newWsSubSocket*(): WsSubSocket =
  WsSubSocket(loop: newLoop(), ws: @[], zcs: @[], subscriptions: @[], ownsLoop: true)

proc getLoop*(s: WsSubSocket): Loop {.inline.} = s.loop
proc run*(s: WsSubSocket) {.inline.} = s.loop.run()
proc runOnce*(s: WsSubSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: WsSubSocket) {.inline.} = s.loop.stop()
proc stopped*(s: WsSubSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: WsSubSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: WsSubSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: WsSubSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: WsSubSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: WsSubSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: WsSubSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc close*(s: WsSubSocket) =
  failPendingWith[SubMessage](s.pendingRecv, "socket closed while awaiting message")
  for zc in s.zcs:
    zc.close()
  s.zcs.setLen(0)
  s.ws.setLen(0)
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc subscribe*(s: WsSubSocket; topic: string) =
  if topic notin s.subscriptions:
    s.subscriptions.add(topic)
  for i in 0 ..< s.zcs.len:
    let zc = s.zcs[i]
    if zc.state == ZmtpEstablished:
      var frame = newSeq[byte](1 + topic.len)
      frame[0] = 1
      if topic.len > 0:
        copyMem(addr frame[1], addr topic[0], topic.len)
      discard zc.sendCommand("SUBSCRIBE", frame)

proc unsubscribe*(s: WsSubSocket; topic: string) =
  s.subscriptions.keepItIf(it != topic)
  for zc in s.zcs:
    if zc.state == ZmtpEstablished:
      var frame = newSeq[byte](1 + topic.len)
      frame[0] = 0
      if topic.len > 0:
        copyMem(addr frame[1], addr topic[0], topic.len)
      discard zc.sendCommand("UNSUBSCRIBE", frame)

proc setBatching*(s: WsSubSocket; on: bool = true) =
  s.batchWrites = on
  for zc in s.zcs:
    zc.conn.setBatching(on)

proc setSendBufferSize*(s: WsSubSocket; bytes: int) =
  s.sndBufSize = bytes
  for zc in s.zcs:
    zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: WsSubSocket; bytes: int) =
  s.rcvBufSize = bytes
  for zc in s.zcs:
    zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: WsSubSocket): int =
  var total = 0
  for w in s.ws:
    total += w.pendingBytes()
  total

proc connect*(s: WsSubSocket; address: string; port: int; path: string = "/";
              opts: WsTransportOptions = defaultWsOptions()) =
  let self = s
  var closed = false
  discard connectWs(s.loop, address, port, path,
    onOpen = proc(ws: WsConnection) {.closure.} =
      let zc = initZmtpConnection(ws.conn, asServer = false, "NULL", skipGreeting = true)
      applyConnOpts(self, zc)
      zc.socketType = "SUB"
      self.ws.add(ws)
      self.zcs.add(zc)
      wsBridge(zc, ws)
      zc.onReady = proc(zc: ZmtpConnection) {.closure.} =
        if zc.peerSocketType != "PUB":
          discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
          zc.close()
          var idx = -1
          for i in 0 ..< self.zcs.len:
            if self.zcs[i] == zc:
              idx = i
              break
          if idx >= 0:
            self.zcs.delete(idx)
            if idx < self.ws.len: self.ws.delete(idx)
          return
        for topic in self.subscriptions:
          var frame = newSeq[byte](1 + topic.len)
          frame[0] = 1
          if topic.len > 0:
            copyMem(addr frame[1], addr topic[0], topic.len)
          discard zc.sendCommand("SUBSCRIBE", frame)
      zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) {.closure.} =
        if self.pendingRecv.len > 0:
          let s = copyBytesToString(data)
          completePendingWith[SubMessage](self.pendingRecv, (topic: s, data: s))
        if self.onMessage != nil:
          self.onMessage(data, data)
      zc.onClose = proc(zc: ZmtpConnection) {.closure.} =
        if closed: return
        closed = true
        var idx = -1
        for i in 0 ..< self.zcs.len:
          if self.zcs[i] == zc:
            idx = i
            break
        if idx >= 0:
          self.zcs.delete(idx)
          if idx < self.ws.len: self.ws.delete(idx)
        if self.onClose != nil: self.onClose()
      wsSendGreeting(zc, ws),
    onClose = proc(ws: WsConnection; code: int; reason: string) {.closure.} =
      if closed: return
      closed = true
      if self.onClose != nil: self.onClose(),
    onError = proc(ws: WsConnection; err: string) {.closure.} =
      discard)

# ── WsReqSocket ───────────────────────────────────────────────────────────────

type
  WsReqSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    ws: WsConnection
    zc: ZmtpConnection
    conn: Connection
    waiting: bool
    onReply*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingReply: Future[string]

proc newWsReqSocket*(loop: Loop): WsReqSocket =
  WsReqSocket(loop: loop, ownsLoop: false)

proc newWsReqSocket*(): WsReqSocket =
  WsReqSocket(loop: newLoop(), ownsLoop: true)

proc getLoop*(s: WsReqSocket): Loop {.inline.} = s.loop
proc run*(s: WsReqSocket) {.inline.} = s.loop.run()
proc runOnce*(s: WsReqSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: WsReqSocket) {.inline.} = s.loop.stop()
proc stopped*(s: WsReqSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: WsReqSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: WsReqSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: WsReqSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: WsReqSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: WsReqSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: WsReqSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc send*(s: WsReqSocket; data: string): bool {.discardable.} =
  if s.zc != nil and s.zc.state == ZmtpEstablished and not s.waiting:
    s.waiting = true
    if s.zc.sendMessage(data.toOpenArrayByte(0, data.high)):
      return true
    s.waiting = false
  false

proc close*(s: WsReqSocket) =
  if s.pendingReply != nil and not s.pendingReply.finished:
    s.pendingReply.fail(newException(WhizClosedError, "socket closed while awaiting reply"))
  s.pendingReply = nil
  if s.zc != nil:
    s.zc.close()
    s.zc = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc setBatching*(s: WsReqSocket; on: bool = true) =
  s.batchWrites = on
  if s.zc != nil: s.zc.conn.setBatching(on)

proc setSendBufferSize*(s: WsReqSocket; bytes: int) =
  s.sndBufSize = bytes
  if s.zc != nil: s.zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: WsReqSocket; bytes: int) =
  s.rcvBufSize = bytes
  if s.zc != nil: s.zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: WsReqSocket): int =
  if s.ws != nil: s.ws.pendingBytes()
  elif s.zc != nil: s.zc.pendingBytes()
  else: 0

proc connect*(s: WsReqSocket; address: string; port: int; path: string = "/";
              opts: WsTransportOptions = defaultWsOptions()) =
  let self = s
  discard connectWs(s.loop, address, port, path,
    onOpen = proc(ws: WsConnection) {.closure.} =
      let zc = initZmtpConnection(ws.conn, asServer = false, "NULL", skipGreeting = true)
      applyConnOpts(self, zc)
      zc.socketType = "REQ"
      self.ws = ws
      self.conn = ws.conn
      self.zc = zc
      wsBridge(zc, ws)
      zc.onReady = proc(zc: ZmtpConnection) {.closure.} =
        if zc.peerSocketType != "REP":
          discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
          zc.close()
          self.zc = nil
          self.ws = nil
      zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) {.closure.} =
        self.waiting = false
        if self.pendingReply != nil and not self.pendingReply.finished:
          self.pendingReply.complete(copyBytesToString(data))
          self.pendingReply = nil
        if self.onReply != nil:
          self.onReply(data)
      zc.onClose = proc(zc: ZmtpConnection) {.closure.} =
        self.zc = nil
        self.ws = nil
        if self.pendingReply != nil and not self.pendingReply.finished:
          self.pendingReply.fail(newException(WhizClosedError, "connection closed while awaiting reply"))
          self.pendingReply = nil
        if self.onClose != nil: self.onClose()
      wsSendGreeting(zc, ws),
    onClose = proc(ws: WsConnection; code: int; reason: string) {.closure.} =
      if self.zc == nil and self.onClose != nil:
        self.onClose(),
    onError = proc(ws: WsConnection; err: string) {.closure.} =
      if self.zc != nil and self.zc.onError != nil:
        self.zc.onError(self.zc, err),
    maxFrameSize = (if opts.maxFrameSize > 0: opts.maxFrameSize else: DefaultMaxFrameSize),
    pingIntervalMs = opts.pingIntervalMs,
    idleTimeoutMs = opts.idleTimeoutMs,
    permessageDeflate = opts.permessageDeflate)

# ── WsRepSocket ───────────────────────────────────────────────────────────────

type
  WsRepSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    wss: WsServer
    ws: WsConnection
    zc: ZmtpConnection
    hasRequest: bool
    onRequest*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRequest: seq[Future[string]]

proc newWsRepSocket*(loop: Loop): WsRepSocket =
  WsRepSocket(loop: loop, ownsLoop: false)

proc newWsRepSocket*(): WsRepSocket =
  WsRepSocket(loop: newLoop(), ownsLoop: true)

proc getLoop*(s: WsRepSocket): Loop {.inline.} = s.loop
proc run*(s: WsRepSocket) {.inline.} = s.loop.run()
proc runOnce*(s: WsRepSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: WsRepSocket) {.inline.} = s.loop.stop()
proc stopped*(s: WsRepSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: WsRepSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: WsRepSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: WsRepSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: WsRepSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: WsRepSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: WsRepSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc send*(s: WsRepSocket; data: string): bool {.discardable.} =
  if s.zc != nil and s.zc.state == ZmtpEstablished and s.hasRequest:
    s.hasRequest = false
    if s.zc.sendMessage(data.toOpenArrayByte(0, data.high)):
      return true
    s.hasRequest = true
  false

proc close*(s: WsRepSocket) =
  failPendingWith[string](s.pendingRequest, "socket closed while awaiting request")
  if s.zc != nil:
    s.zc.close()
    if s.onClose != nil: s.onClose()
    s.zc = nil
  if s.wss != nil:
    s.wss.close()
    s.wss = nil
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc setBatching*(s: WsRepSocket; on: bool = true) =
  s.batchWrites = on
  if s.zc != nil: s.zc.conn.setBatching(on)

proc setSendBufferSize*(s: WsRepSocket; bytes: int) =
  s.sndBufSize = bytes
  if s.zc != nil: s.zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: WsRepSocket; bytes: int) =
  s.rcvBufSize = bytes
  if s.zc != nil: s.zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: WsRepSocket): int =
  if s.ws != nil: s.ws.pendingBytes()
  elif s.zc != nil: s.zc.pendingBytes()
  else: 0

proc `bind`*(s: WsRepSocket; address: string; port: int;
             opts: WsTransportOptions = defaultWsOptions()) =
  s.wss = newWsServerWithOpts(s.loop, opts)
  s.wss.onOpen do (ws: WsConnection):
    if s.zc != nil:
      ws.closeWs(1000, "Only one connection allowed")
      return
    let zc = initZmtpConnection(ws.conn, asServer = true, "NULL", skipGreeting = true)
    applyConnOpts(s, zc)
    zc.socketType = "REP"
    ws.conn.data = cast[pointer](zc)
    s.ws = ws
    s.zc = zc
    wsBridge(zc, ws)
    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "REQ":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        s.zc = nil
        s.ws = nil
        return
    zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      if not s.hasRequest:
        s.hasRequest = true
        if s.pendingRequest.len > 0:
          completePendingWith[string](s.pendingRequest, copyBytesToString(data))
        if s.onRequest != nil:
          s.onRequest(data)
    zc.onClose = proc(zc: ZmtpConnection) =
      s.zc = nil
      s.ws = nil
      if s.onClose != nil: s.onClose()
    wsSendGreeting(zc, ws)
  s.wss.listen(address, port)

# ── WsPushSocket ──────────────────────────────────────────────────────────────

type
  WsPushSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    wss: WsServer
    ws: seq[WsConnection]
    zcs: seq[ZmtpConnection]
    rrIndex: int
    onClose*: proc() {.closure.}

proc newWsPushSocket*(loop: Loop): WsPushSocket =
  WsPushSocket(loop: loop, ws: @[], zcs: @[], rrIndex: 0, ownsLoop: false)

proc newWsPushSocket*(): WsPushSocket =
  WsPushSocket(loop: newLoop(), ws: @[], zcs: @[], rrIndex: 0, ownsLoop: true)

proc getLoop*(s: WsPushSocket): Loop {.inline.} = s.loop
proc run*(s: WsPushSocket) {.inline.} = s.loop.run()
proc runOnce*(s: WsPushSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: WsPushSocket) {.inline.} = s.loop.stop()
proc stopped*(s: WsPushSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: WsPushSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: WsPushSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: WsPushSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: WsPushSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: WsPushSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: WsPushSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc send*(s: WsPushSocket; data: string): bool {.discardable.} =
  if s.zcs.len == 0: return false
  if s.rrIndex >= s.zcs.len: s.rrIndex = 0
  let idx = s.rrIndex
  s.rrIndex = (s.rrIndex + 1) mod s.zcs.len
  let zc = s.zcs[idx]
  if zc.state == ZmtpEstablished:
    return zc.sendMessage(data.toOpenArrayByte(0, data.high))
  false

proc close*(s: WsPushSocket) =
  for zc in s.zcs:
    zc.close()
  s.zcs.setLen(0)
  s.ws.setLen(0)
  if s.wss != nil:
    s.wss.close()
    s.wss = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc setBatching*(s: WsPushSocket; on: bool = true) =
  s.batchWrites = on
  for zc in s.zcs:
    zc.conn.setBatching(on)

proc setSendBufferSize*(s: WsPushSocket; bytes: int) =
  s.sndBufSize = bytes
  for zc in s.zcs:
    zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: WsPushSocket; bytes: int) =
  s.rcvBufSize = bytes
  for zc in s.zcs:
    zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: WsPushSocket): int =
  var total = 0
  for w in s.ws:
    total += w.pendingBytes()
  total

proc `bind`*(s: WsPushSocket; address: string; port: int;
             opts: WsTransportOptions = defaultWsOptions()) =
  s.wss = newWsServerWithOpts(s.loop, opts)
  s.wss.onOpen do (ws: WsConnection):
    let zc = initZmtpConnection(ws.conn, asServer = true, "NULL", skipGreeting = true)
    applyConnOpts(s, zc)
    zc.socketType = "PUSH"
    ws.conn.data = cast[pointer](zc)
    wsBridge(zc, ws)
    s.ws.add(ws)
    s.zcs.add(zc)
    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "PULL":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        var idx = -1
        for i in 0 ..< s.zcs.len:
          if s.zcs[i] == zc:
            idx = i
            break
        if idx >= 0:
          s.zcs.delete(idx)
          if idx < s.ws.len: s.ws.delete(idx)
    zc.onClose = proc(zc: ZmtpConnection) =
      var idx = -1
      for i in 0 ..< s.zcs.len:
        if s.zcs[i] == zc:
          idx = i
          break
      if idx >= 0:
        s.zcs.delete(idx)
        if idx < s.ws.len: s.ws.delete(idx)
      if s.zcs.len == 0 and s.onClose != nil:
        s.onClose()
    wsSendGreeting(zc, ws)
  s.wss.listen(address, port)

proc connect*(s: WsPushSocket; address: string; port: int; path: string = "/";
              opts: WsTransportOptions = defaultWsOptions()) =
  let self = s
  var closed = false
  discard connectWs(s.loop, address, port, path,
    onOpen = proc(ws: WsConnection) {.closure.} =
      let zc = initZmtpConnection(ws.conn, asServer = false, "NULL", skipGreeting = true)
      applyConnOpts(self, zc)
      zc.socketType = "PUSH"
      self.ws.add(ws)
      self.zcs.add(zc)
      wsBridge(zc, ws)
      zc.onReady = proc(zc: ZmtpConnection) {.closure.} =
        if zc.peerSocketType != "PULL":
          discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
          zc.close()
      zc.onClose = proc(zc: ZmtpConnection) {.closure.} =
        if closed: return
        closed = true
        var idx = -1
        for i in 0 ..< self.zcs.len:
          if self.zcs[i] == zc:
            idx = i
            break
        if idx >= 0:
          self.zcs.delete(idx)
          if idx < self.ws.len: self.ws.delete(idx)
        if self.zcs.len == 0 and self.onClose != nil:
          self.onClose()
      wsSendGreeting(zc, ws),
    onClose = proc(ws: WsConnection; code: int; reason: string) {.closure.} =
      if closed: return
      closed = true
      if self.zcs.len == 0 and self.onClose != nil:
        self.onClose(),
    onError = proc(ws: WsConnection; err: string) {.closure.} =
      discard,
    maxFrameSize = (if opts.maxFrameSize > 0: opts.maxFrameSize else: DefaultMaxFrameSize),
    pingIntervalMs = opts.pingIntervalMs,
    idleTimeoutMs = opts.idleTimeoutMs,
    permessageDeflate = opts.permessageDeflate)

# ── WsPullSocket ──────────────────────────────────────────────────────────────

type
  WsPullSocket* = ref object
    loop: Loop
    ownsLoop: bool
    sndBufSize, rcvBufSize: int
    batchWrites: bool
    wss: WsServer
    ws: seq[WsConnection]
    zcs: seq[ZmtpConnection]
    onMessage*: proc(data: openArray[byte]) {.closure.}
    onClose*: proc() {.closure.}
    pendingRecv: seq[Future[string]]

proc newWsPullSocket*(loop: Loop): WsPullSocket =
  WsPullSocket(loop: loop, ws: @[], zcs: @[], ownsLoop: false)

proc newWsPullSocket*(): WsPullSocket =
  WsPullSocket(loop: newLoop(), ws: @[], zcs: @[], ownsLoop: true)

proc getLoop*(s: WsPullSocket): Loop {.inline.} = s.loop
proc run*(s: WsPullSocket) {.inline.} = s.loop.run()
proc runOnce*(s: WsPullSocket) {.inline.} = s.loop.runOnce()
proc stop*(s: WsPullSocket) {.inline.} = s.loop.stop()
proc stopped*(s: WsPullSocket): bool {.inline.} = s.loop.stopped()
proc addTimer*(s: WsPullSocket; delayMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addTimer(delayMs, cb)
proc addInterval*(s: WsPullSocket; intervalMs: int; cb: TimerCallback): TimerId {.inline.} =
  s.loop.addInterval(intervalMs, cb)
proc cancelTimer*(s: WsPullSocket; id: TimerId) {.inline.} =
  s.loop.cancelTimer(id)
proc pauseTimer*(s: WsPullSocket; id: TimerId) {.inline.} =
  s.loop.pauseTimer(id)
proc resumeTimer*(s: WsPullSocket; id: TimerId) {.inline.} =
  s.loop.resumeTimer(id)
proc deferCall*(s: WsPullSocket; cb: types.Callback) {.inline.} =
  s.loop.deferCall(cb)

proc send*(s: WsPullSocket; data: string): bool {.discardable.} =
  if s.zcs.len == 0: return false
  let zc = s.zcs[^1]
  if zc.state == ZmtpEstablished:
    return zc.sendMessage(data.toOpenArrayByte(0, data.high))
  false

proc close*(s: WsPullSocket) =
  failPendingWith[string](s.pendingRecv, "socket closed while awaiting message")
  for zc in s.zcs:
    zc.close()
  s.zcs.setLen(0)
  s.ws.setLen(0)
  if s.wss != nil:
    s.wss.close()
    s.wss = nil
  if s.onClose != nil: s.onClose()
  if s.ownsLoop and s.loop != nil:
    s.loop.close()

proc setBatching*(s: WsPullSocket; on: bool = true) =
  s.batchWrites = on
  for zc in s.zcs:
    zc.conn.setBatching(on)

proc setSendBufferSize*(s: WsPullSocket; bytes: int) =
  s.sndBufSize = bytes
  for zc in s.zcs:
    zc.conn.setSendBufferSize(bytes)

proc setRecvBufferSize*(s: WsPullSocket; bytes: int) =
  s.rcvBufSize = bytes
  for zc in s.zcs:
    zc.conn.setRecvBufferSize(bytes)

proc pendingBytes*(s: WsPullSocket): int =
  var total = 0
  for w in s.ws:
    total += w.pendingBytes()
  total

proc `bind`*(s: WsPullSocket; address: string; port: int;
             opts: WsTransportOptions = defaultWsOptions()) =
  s.wss = newWsServerWithOpts(s.loop, opts)
  s.wss.onOpen do (ws: WsConnection):
    let zc = initZmtpConnection(ws.conn, asServer = true, "NULL", skipGreeting = true)
    applyConnOpts(s, zc)
    zc.socketType = "PULL"
    ws.conn.data = cast[pointer](zc)
    wsBridge(zc, ws)
    s.ws.add(ws)
    s.zcs.add(zc)
    zc.onReady = proc(zc: ZmtpConnection) =
      if zc.peerSocketType != "PUSH":
        discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
        zc.close()
        var idx = -1
        for i in 0 ..< s.zcs.len:
          if s.zcs[i] == zc:
            idx = i
            break
        if idx >= 0:
          s.zcs.delete(idx)
          if idx < s.ws.len: s.ws.delete(idx)
    zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      if s.pendingRecv.len > 0:
        completePendingWith[string](s.pendingRecv, copyBytesToString(data))
      if s.onMessage != nil:
        s.onMessage(data)
    zc.onClose = proc(zc: ZmtpConnection) =
      var idx = -1
      for i in 0 ..< s.zcs.len:
        if s.zcs[i] == zc:
          idx = i
          break
      if idx >= 0:
        s.zcs.delete(idx)
        if idx < s.ws.len: s.ws.delete(idx)
      if s.zcs.len == 0 and s.onClose != nil:
        s.onClose()
    wsSendGreeting(zc, ws)
  s.wss.listen(address, port)

proc connect*(s: WsPullSocket; address: string; port: int; path: string = "/";
              opts: WsTransportOptions = defaultWsOptions()) =
  let self = s
  var closed = false
  discard connectWs(s.loop, address, port, path,
    onOpen = proc(ws: WsConnection) {.closure.} =
      let zc = initZmtpConnection(ws.conn, asServer = false, "NULL", skipGreeting = true)
      applyConnOpts(self, zc)
      zc.socketType = "PULL"
      self.ws.add(ws)
      self.zcs.add(zc)
      wsBridge(zc, ws)
      zc.onReady = proc(zc: ZmtpConnection) {.closure.} =
        if zc.peerSocketType != "PUSH":
          discard zc.sendCommand("ERROR", "Invalid socket type: " & zc.peerSocketType)
          zc.close()
          closed = true
          var idx = -1
          for i in 0 ..< self.zcs.len:
            if self.zcs[i] == zc:
              idx = i
              break
          if idx >= 0:
            self.zcs.delete(idx)
            if idx < self.ws.len: self.ws.delete(idx)
      zc.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) {.closure.} =
        if self.pendingRecv.len > 0:
          completePendingWith[string](self.pendingRecv, copyBytesToString(data))
        if self.onMessage != nil:
          self.onMessage(data)
      zc.onClose = proc(zc: ZmtpConnection) {.closure.} =
        if closed: return
        closed = true
        var idx = -1
        for i in 0 ..< self.zcs.len:
          if self.zcs[i] == zc:
            idx = i
            break
        if idx >= 0:
          self.zcs.delete(idx)
          if idx < self.ws.len: self.ws.delete(idx)
        if self.zcs.len == 0 and self.onClose != nil:
          self.onClose()
      wsSendGreeting(zc, ws),
    onClose = proc(ws: WsConnection; code: int; reason: string) {.closure.} =
      if closed: return
      closed = true
      if self.zcs.len == 0 and self.onClose != nil:
        self.onClose(),
    onError = proc(ws: WsConnection; err: string) {.closure.} =
      discard,
    maxFrameSize = (if opts.maxFrameSize > 0: opts.maxFrameSize else: DefaultMaxFrameSize),
    pingIntervalMs = opts.pingIntervalMs,
    idleTimeoutMs = opts.idleTimeoutMs,
    permessageDeflate = opts.permessageDeflate)

# ── Async API ─────────────────────────────────────────────────────────────────

proc recvAsync*(s: WsPairSocket; timeoutMs: int = -1): Future[string] =
  ## Awaitable receive of the next WS PAIR message. Coexists with `onMessage`;
  ## the payload is copied to an owned string before the future completes.
  let fut = newTrackedFuture[string](s.loop)
  s.pendingRecv.add(fut)
  let tid = armTimeoutFor[string](s.loop, fut, timeoutMs)
  cancelTimeoutFor[string](s.loop, tid, fut)
  ensurePump[string](s.loop, fut)
  fut

proc sendAsync*(s: WsPairSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `send` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: WsPairSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc sendAsync*(s: WsPubSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `publish` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.publish(data))
  fut

proc publishAsync*(s: WsPubSocket; data: string): Future[bool] =
  ## Naming-symmetry alias for `sendAsync`; publishes `data` to subscribers.
  let fut = newFuture[bool]()
  fut.complete(s.publish(data))
  fut

proc runAsync*(s: WsPubSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvAsync*(s: WsSubSocket; timeoutMs: int = -1): Future[SubMessage] =
  ## Awaitable receive of the next WS SUB message. Coexists with `onMessage`;
  ## the payload is copied to an owned string before the future completes.
  ## Topic equals data (WS pub/sub carries a single frame); use prefix
  ## matching on `topic`/`data` for filtering.
  let fut = newTrackedFuture[SubMessage](s.loop)
  s.pendingRecv.add(fut)
  let tid = armTimeoutFor[SubMessage](s.loop, fut, timeoutMs)
  cancelTimeoutFor[SubMessage](s.loop, tid, fut)
  ensurePump[SubMessage](s.loop, fut)
  fut

proc runAsync*(s: WsSubSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvReplyAsync*(s: WsReqSocket; timeoutMs: int = -1): Future[string] =
  ## Awaitable receive of the next WS REQ reply. Coexists with `onReply`;
  ## the payload is copied to an owned string before the future completes.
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

proc requestAsync*(s: WsReqSocket; data: string;
    timeoutMs: int = -1): Future[string] =
  ## Sends one request then awaits the next reply.
  if not s.send(data):
    let f = newFuture[string]()
    f.fail(newException(IOError, "request not sent: no connection or reply pending"))
    return f
  s.recvReplyAsync(timeoutMs)

proc sendAsync*(s: WsReqSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `send` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: WsReqSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvRequestAsync*(s: WsRepSocket; timeoutMs: int = -1): Future[string] =
  ## Awaitable receive of the next WS REP request. Coexists with `onRequest`;
  ## the payload is copied to an owned string before the future completes.
  let fut = newTrackedFuture[string](s.loop)
  s.pendingRequest.add(fut)
  let tid = armTimeoutFor[string](s.loop, fut, timeoutMs)
  cancelTimeoutFor[string](s.loop, tid, fut)
  ensurePump[string](s.loop, fut)
  fut

proc replyAsync*(s: WsRepSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `send` reply for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc sendAsync*(s: WsRepSocket; data: string): Future[bool] =
  ## Alias for `replyAsync`; sends the reply to the pending request.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: WsRepSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc sendAsync*(s: WsPushSocket; data: string): Future[bool] =
  ## Async wrapper over the nonblocking `send` for composition in async code.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: WsPushSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)

proc recvAsync*(s: WsPullSocket; timeoutMs: int = -1): Future[string] =
  ## Awaitable receive of the next WS PULL message. Coexists with `onMessage`;
  ## the payload is copied to an owned string before the future completes.
  let fut = newTrackedFuture[string](s.loop)
  s.pendingRecv.add(fut)
  let tid = armTimeoutFor[string](s.loop, fut, timeoutMs)
  cancelTimeoutFor[string](s.loop, tid, fut)
  ensurePump[string](s.loop, fut)
  fut

proc sendAsync*(s: WsPullSocket; data: string): Future[bool] =
  ## Async wrapper over `WsPullSocket.send` (most recent PUSH peer) for symmetry.
  let fut = newFuture[bool]()
  fut.complete(s.send(data))
  fut

proc runAsync*(s: WsPullSocket): Future[void] {.async.} =
  ## Drives the socket loop cooperatively with asyncdispatch until `stop`.
  await runLoopAsync(s.loop)
