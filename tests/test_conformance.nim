## tests/test_conformance.nim — Formal ZMTP 3.0 conformance tests (RFC 23).
##
## Wire-level checks with no network: two ZMTP endpoints are linked through
## an in-memory tunnel (sendOverride captures bytes, pump delivers them),
## so every greeting, command, and frame boundary is exact and
## deterministic. Live loopback is used only for the socket-type mismatch
## rule, which lives in the pattern layer. Interop with real libzmq peers
## is covered separately by tests/bench_vs_zmq.nim.
import whiz/zmtp
import whiz/pair
import whiz/reqrep
import std/[unittest, strutils]

proc toStr(data: openArray[byte]): string = zmtp.toStr(data)

type Tunnel = ref object
  a, b: ZmtpConnection
  aOut, bOut: seq[byte]

proc newTunnel(aType, bType: string): Tunnel =
  result = Tunnel(aOut: @[], bOut: @[])
  let t = result
  t.a = initTunnelConnection(false)
  t.b = initTunnelConnection(true)
  t.a.socketType = aType
  t.b.socketType = bType
  t.a.sendOverride = proc(zc: ZmtpConnection; data: openArray[byte]): int =
    for bb in data: t.aOut.add(bb)
    data.len
  t.b.sendOverride = proc(zc: ZmtpConnection; data: openArray[byte]): int =
    for bb in data: t.bOut.add(bb)
    data.len

proc pump(t: Tunnel) =
  ## Delivers captured bytes in both directions until quiescent.
  var guard = 0
  while (t.aOut.len > 0 or t.bOut.len > 0) and guard < 1000:
    inc guard
    if t.aOut.len > 0:
      let chunk = t.aOut
      t.aOut = @[]
      t.b.feed(chunk)
    if t.bOut.len > 0:
      let chunk = t.bOut
      t.bOut = @[]
      t.a.feed(chunk)
  doAssert guard < 1000, "tunnel did not settle"

proc shake(t: Tunnel) =
  ## Full NULL greeting + READY exchange. Both ends reach Established.
  t.b.feed(buildGreeting(false, "NULL"))
  t.a.feed(buildGreeting(true, "NULL"))
  t.pump()

proc frameOf(payload: string; flags = 0.byte): seq[byte] =
  result = newSeq[byte](2 + payload.len)
  result[0] = flags
  result[1] = byte(payload.len)
  for i, c in payload: result[2 + i] = byte(c)

suite "conformance_greeting":

  test "greeting_layout":
    let g = buildGreeting(false, "PLAIN")
    check g.len == 64
    check g[0] == ZmtpSignature
    for i in 1 .. 8: check g[i] == 0
    check g[9] == ZmtpMarker
    check g[10] == ZmtpMajor
    check g[11] == ZmtpMinor
    check toStr(g.toOpenArray(12, 16)) == "PLAIN"
    check g[17] == 0 # NUL-padded mechanism
    check g[31] == 0
    check g[32] == 0 # client
    for i in 33 .. 63: check g[i] == 0
    let gs = buildGreeting(true, "NULL")
    check gs[32] == 1 # server flag
    check toStr(gs.toOpenArray(12, 15)) == "NULL"

  test "greeting_bad_signature_rejected":
    let t = newTunnel("PAIR", "PAIR")
    var err = ""
    t.b.onError = proc(zc: ZmtpConnection; reason: string) = err = reason
    var g = buildGreeting(false, "NULL")
    g[0] = 0x00
    t.b.feed(g)
    check t.b.state == ZmtpClosed
    check err == "Invalid greeting signature"

  test "greeting_bad_marker_rejected":
    let t = newTunnel("PAIR", "PAIR")
    var err = ""
    t.b.onError = proc(zc: ZmtpConnection; reason: string) = err = reason
    var g = buildGreeting(false, "NULL")
    g[9] = 0x00
    t.b.feed(g)
    check t.b.state == ZmtpClosed
    check err == "Invalid greeting signature"

  test "greeting_unsupported_mechanism_rejected":
    let t = newTunnel("PAIR", "PAIR")
    var err = ""
    t.b.onError = proc(zc: ZmtpConnection; reason: string) = err = reason
    var g = buildGreeting(false, "NULL")
    for i, c in "GSSAPI":
      g[12 + i] = byte(c)
    t.b.feed(g)
    check t.b.state == ZmtpClosed
    check err == "Unsupported mechanism: GSSAPI"

  test "greeting_short_waits_for_rest":
    let t = newTunnel("PAIR", "PAIR")
    let g = buildGreeting(false, "NULL")
    t.b.feed(g.toOpenArray(0, 62))
    check t.b.state == ZmtpGreeting
    t.b.feed(g.toOpenArray(63, 63))
    check t.b.state == ZmtpReady # NULL accepted, READY emitted

  test "greeting_split_across_chunks":
    let t = newTunnel("PAIR", "PAIR")
    var readyA, readyB = false
    t.a.onReady = proc(zc: ZmtpConnection) = readyA = true
    t.b.onReady = proc(zc: ZmtpConnection) = readyB = true
    let ga = buildGreeting(false, "NULL")
    let gb = buildGreeting(true, "NULL")
    t.b.feed(ga.toOpenArray(0, 29))
    t.b.feed(ga.toOpenArray(30, 63))
    t.a.feed(gb.toOpenArray(0, 29))
    t.a.feed(gb.toOpenArray(30, 63))
    t.pump()
    check readyA and readyB
    check t.a.state == ZmtpEstablished
    check t.b.state == ZmtpEstablished

suite "conformance_handshake":

  test "null_handshake_establishes_both":
    let t = newTunnel("PAIR", "PAIR")
    var readyA, readyB = false
    t.a.onReady = proc(zc: ZmtpConnection) = readyA = true
    t.b.onReady = proc(zc: ZmtpConnection) = readyB = true
    t.shake()
    check readyA and readyB
    check t.a.state == ZmtpEstablished
    check t.b.state == ZmtpEstablished

  test "ready_carries_socket_type":
    let t = newTunnel("REQ", "REP")
    t.b.feed(buildGreeting(false, "NULL"))
    # Server's READY is captured before delivery.
    check t.bOut.len > 0
    check (t.bOut[0] and ZmtpCommand) != 0
    let raw = toStr(t.bOut)
    check raw.contains("READY")
    check raw.contains("Socket-Type")
    check raw.contains("REP")

  test "core_accepts_any_socket_type":
    ## Socket-type enforcement lives in the pattern layer; the core
    ## completes the handshake for any well-formed READY.
    let t = newTunnel("PAIR", "REQ")
    t.shake()
    check t.a.peerSocketType == "REQ"
    check t.b.peerSocketType == "PAIR"
    check t.a.state == ZmtpEstablished

  test "data_before_ready_stalls_without_crash":
    ## A data frame ahead of READY violates the protocol. The endpoint
    ## waits instead of crashing or advancing.
    let t = newTunnel("PAIR", "PAIR")
    t.b.feed(buildGreeting(false, "NULL"))
    check t.b.state == ZmtpReady
    t.b.feed(frameOf("early"))
    check t.b.state == ZmtpReady

suite "conformance_commands":

  test "subscribe_delivers_topic":
    let t = newTunnel("PUB", "SUB")
    t.shake()
    var topics: seq[string] = @[]
    t.b.onSubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
      topics.add(toStr(topic))
    var sub = newSeq[byte](1 + 6)
    sub[0] = 1
    for i, c in "sports": sub[1 + i] = byte(c)
    discard t.a.sendCommand("SUBSCRIBE", sub)
    t.pump()
    check topics == @["sports"]

  test "subscribe_empty_topic":
    let t = newTunnel("PUB", "SUB")
    t.shake()
    var n = 0
    var gotEmpty = false
    t.b.onSubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
      inc n
      gotEmpty = topic.len == 0
    discard t.a.sendCommand("SUBSCRIBE", @[byte(1)])
    t.pump()
    check n == 1
    check gotEmpty

  test "unsubscribe_delivers_topic":
    let t = newTunnel("PUB", "SUB")
    t.shake()
    var topics: seq[string] = @[]
    t.b.onUnsubscribe = proc(zc: ZmtpConnection; topic: openArray[byte]) =
      topics.add(toStr(topic))
    var unsub = newSeq[byte](1 + 6)
    unsub[0] = 0
    for i, c in "sports": unsub[1 + i] = byte(c)
    discard t.a.sendCommand("UNSUBSCRIBE", unsub)
    t.pump()
    check topics == @["sports"]

  test "error_closes_with_reason":
    let t = newTunnel("PAIR", "PAIR")
    t.shake()
    var err = ""
    t.b.onError = proc(zc: ZmtpConnection; reason: string) = err = reason
    discard t.a.sendCommand("ERROR", "boom")
    t.pump()
    check err == "boom"
    check t.b.state == ZmtpClosed
    # Traffic after ERROR is dropped, not delivered.
    var got = 0
    t.b.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) = inc got
    discard t.a.sendMessage("late".toOpenArrayByte(0, 3))
    t.pump()
    check got == 0

  test "unknown_command_ignored":
    let t = newTunnel("PAIR", "PAIR")
    t.shake()
    var err = ""
    t.b.onError = proc(zc: ZmtpConnection; reason: string) = err = reason
    discard t.a.sendCommand("WAT", "x")
    t.pump()
    check err == ""
    check t.b.state == ZmtpEstablished

suite "conformance_framing":

  test "short_frame_two_byte_header":
    let t = newTunnel("PAIR", "PAIR")
    t.shake()
    var got: seq[string] = @[]
    t.b.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      got.add(toStr(data))
    discard t.a.sendMessage("hi".toOpenArrayByte(0, 1))
    check t.aOut == @[byte(0), byte(2), byte('h'), byte('i')]
    t.pump()
    check got == @["hi"]

  test "boundary_255_short_256_long":
    let t = newTunnel("PAIR", "PAIR")
    t.shake()
    var got: seq[string] = @[]
    t.b.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      got.add(toStr(data))
    var p255 = newString(255)
    for i in 0 ..< 255: p255[i] = 'a'
    discard t.a.sendMessage(p255.toOpenArrayByte(0, p255.high))
    check t.aOut.len == 2 + 255
    check t.aOut[0] == 0 and t.aOut[1] == 255
    var p256 = newString(256)
    for i in 0 ..< 256: p256[i] = 'b'
    discard t.a.sendMessage(p256.toOpenArrayByte(0, p256.high))
    let longHdr = t.aOut[^256 .. ^1]
    check (longHdr[0] and ZmtpLong) != 0
    t.pump()
    check got == @[p255, p256]

  test "long_frame_round_trip":
    let t = newTunnel("PAIR", "PAIR")
    t.shake()
    var got = ""
    t.b.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      got = toStr(data)
    var payload = newString(70000)
    for i in 0 ..< payload.len: payload[i] = char(byte(i and 0xFF))
    discard t.a.sendMessage(payload.toOpenArrayByte(0, payload.high))
    check t.aOut.len == 10 + payload.len
    t.pump()
    check got == payload

  test "split_frame_reassembled":
    let t = newTunnel("PAIR", "PAIR")
    t.shake()
    var got: seq[string] = @[]
    t.b.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      got.add(toStr(data))
    let f = frameOf("split-me")
    t.b.feed(f.toOpenArray(0, 3))
    check got.len == 0
    t.b.feed(f.toOpenArray(4, f.high))
    check got == @["split-me"]

  test "multiple_frames_one_chunk":
    let t = newTunnel("PAIR", "PAIR")
    t.shake()
    var got: seq[string] = @[]
    t.b.onMessage = proc(zc: ZmtpConnection; data: openArray[byte]) =
      got.add(toStr(data))
    var chunk: seq[byte] = @[]
    for w in ["one", "two", "three"]:
      chunk.add(frameOf(w))
    t.b.feed(chunk)
    check got == @["one", "two", "three"]

suite "conformance_multipart":

  test "more_flag_accumulates_one_message":
    let t = newTunnel("CLIENT", "SERVER")
    t.shake()
    var msgs: seq[seq[string]] = @[]
    t.b.onMultipart = proc(zc: ZmtpConnection; frames: seq[seq[byte]]) =
      var m: seq[string] = @[]
      for f in frames: m.add(toStr(f))
      msgs.add(m)
    var f1 = newSeq[byte](2)
    for i, c in "ab": f1[i] = byte(c)
    var f2 = newSeq[byte](2)
    for i, c in "cd": f2[i] = byte(c)
    check t.a.sendMultipart(@[f1, f2])
    # First frame on the wire carries MORE, last does not.
    check (t.aOut[0] and ZmtpMore) != 0
    let secondOff = 2 + f1.len
    check (t.aOut[secondOff] and ZmtpMore) == 0
    t.pump()
    check msgs == @[@["ab", "cd"]]

  test "single_frame_multipart_is_one_element":
    let t = newTunnel("CLIENT", "SERVER")
    t.shake()
    var msgs: seq[seq[string]] = @[]
    t.b.onMultipart = proc(zc: ZmtpConnection; frames: seq[seq[byte]]) =
      var m: seq[string] = @[]
      for f in frames: m.add(toStr(f))
      msgs.add(m)
    check t.a.sendMultipart(@[frameOf("solo")[2 .. ^1]])
    t.pump()
    check msgs == @[@["solo"]]

  test "oversize_multipart_errors_and_closes":
    check MaxMultipartBytes == 32 * 1024 * 1024
    let t = newTunnel("CLIENT", "SERVER")
    t.shake()
    var err = ""
    t.b.onError = proc(zc: ZmtpConnection; reason: string) = err = reason
    var got = 0
    t.b.onMultipart = proc(zc: ZmtpConnection; frames: seq[seq[byte]]) =
      inc got
    let big1 = newSeq[byte](17 * 1024 * 1024)
    let big2 = newSeq[byte](17 * 1024 * 1024)
    check t.a.sendMultipart(@[big1, big2])
    t.pump()
    check err == "Multipart message too large"
    check t.b.state == ZmtpClosed
    check got == 0

suite "conformance_socket_types":

  test "mismatch_pair_req_closes_both":
    let loop = newLoop()
    let port = 29701
    let srv = newPairSocket(loop)
    srv.`bind`("127.0.0.1", port)
    let cli = newReqSocket(loop)
    var cliDied = false
    var replies = 0
    cli.onClose = proc() = cliDied = true
    cli.onReply = proc(data: openArray[byte]) = inc replies
    discard loop.addTimer(50) do (id: int):
      cli.connect("127.0.0.1", port)
    discard loop.addTimer(800) do (id: int):
      loop.stop()
    loop.run()
    check srv.conn == nil
    check cliDied
    check replies == 0
    cli.close()
    srv.close()
    loop.close()

suite "conformance_framing_codec":

  test "encode_decode_round_trip":
    for size in [0, 1, 255, 256, 70000]:
      var payload = newString(size)
      for i in 0 ..< size: payload[i] = char(byte(i and 0xFF))
      let f = encodeFrame(ZmtpMore, payload.toOpenArrayByte(0, payload.high))
      if size <= 255:
        check f.len == 2 + size
        check f[0] == ZmtpMore
        check f[1] == byte(size)
      else:
        check f.len == 10 + size
        check (f[0] and ZmtpLong) != 0
        check (f[0] and ZmtpMore) != 0
      let (ok, flags, body, bodyLen, consumed) =
        readFrame(cast[ptr byte](unsafeAddr f[0]), f.len)
      check ok
      check (flags and ZmtpMore) != 0
      check bodyLen == size
      check consumed == f.len
      if size > 0:
        check equalMem(body, unsafeAddr payload[0], size)

  test "readframe_rejects_truncated":
    let f = encodeFrame(0, "hello".toOpenArrayByte(0, 4))
    for cut in [0, 1, 2, 3, 6]:
      let (ok, _, _, _, _) =
        readFrame(cast[ptr byte](unsafeAddr f[0]), cut)
      check not ok
    let (ok, _, _, bodyLen, consumed) =
      readFrame(cast[ptr byte](unsafeAddr f[0]), f.len)
    check ok and bodyLen == 5 and consumed == f.len
