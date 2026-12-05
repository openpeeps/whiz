## tests/test_dtls.nim — Tests for DTLS transport (UDP, POSIX only).
##
## Certificates are ephemeral and self-signed: generated with the openssl
## CLI at startup, clients connect with verifyPeer=false.

import whiz/dtls
import std/[unittest, os]

let haveDtlsDeps =
  when defined(windows): false # powpow DTLS is POSIX-only (raises DtlsError)
  else: findExe("openssl").len > 0

var nextPort = 29500
proc allocPort: int = result = nextPort; inc nextPort

proc toStr(data: openArray[byte]): string =
  result = newString(data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

if haveDtlsDeps:
  let dtlsCertFile = getTempDir() / "whiz-dtls-test-cert.pem"
  let dtlsKeyFile = getTempDir() / "whiz-dtls-test-key.pem"

  let rc = execShellCmd("openssl req -x509 -newkey rsa:2048 -nodes " &
    "-keyout " & dtlsKeyFile & " -out " & dtlsCertFile & " -days 1 " &
    "-subj /CN=localhost 2>/dev/null")
  doAssert rc == 0, "openssl cert generation failed"

  suite "dtls_pair":

    test "test_dtls_pair_basic":
      var received = ""
      let loop = newLoop()
      let port = allocPort()
      let srv = newDtlsPairSocket(loop)
      srv.setDtlsServer(dtlsCertFile, dtlsKeyFile)
      srv.`bind`("127.0.0.1", port)
      let cli = newDtlsPairSocket(loop)
      cli.setDtlsClient(verifyPeer = false)
      srv.onMessage = proc(data: openArray[byte]) {.closure.} =
        received = toStr(data)
      discard loop.addTimer(100) do (id: int):
        cli.connect("127.0.0.1", port)
      discard loop.addTimer(800) do (id: int):
        discard cli.send("hello dtls")
      discard loop.addTimer(2500) do (id: int):
        loop.stop()
      loop.run()
      check received == "hello dtls"
      check cli.zc != nil and cli.zc.state == ZmtpEstablished
      cli.close()
      srv.close()
      loop.close()

    test "test_dtls_pair_second_peer_rejected":
      ## Exclusive PAIR keeps the first session; a second handshake is closed.
      var received = 0
      let loop = newLoop()
      let port = allocPort()
      let srv = newDtlsPairSocket(loop)
      srv.setDtlsServer(dtlsCertFile, dtlsKeyFile)
      srv.`bind`("127.0.0.1", port)
      let cli1 = newDtlsPairSocket(loop)
      cli1.setDtlsClient(verifyPeer = false)
      let cli2 = newDtlsPairSocket(loop)
      cli2.setDtlsClient(verifyPeer = false)
      srv.onMessage = proc(data: openArray[byte]) {.closure.} =
        inc received
      discard loop.addTimer(100) do (id: int):
        cli1.connect("127.0.0.1", port)
      discard loop.addTimer(800) do (id: int):
        discard cli1.send("one")
      discard loop.addTimer(1000) do (id: int):
        cli2.connect("127.0.0.1", port)
      discard loop.addTimer(1600) do (id: int):
        discard cli1.send("two")
      discard loop.addTimer(2600) do (id: int):
        loop.stop()
      loop.run()
      check received == 2
      check cli2.zc == nil or cli2.zc.state != ZmtpEstablished
      cli1.close()
      cli2.close()
      srv.close()
      loop.close()

    test "test_dtls_pair_large_frame":
      ## A 64 KiB frame spans many DTLS records and is reassembled by feed.
      var payload = newString(65536)
      for i in 0 ..< payload.len: payload[i] = char(byte(i and 0xFF))
      var got = ""
      let loop = newLoop()
      let port = allocPort()
      let srv = newDtlsPairSocket(loop)
      srv.setDtlsServer(dtlsCertFile, dtlsKeyFile)
      srv.`bind`("127.0.0.1", port)
      let cli = newDtlsPairSocket(loop)
      cli.setDtlsClient(verifyPeer = false)
      srv.onMessage = proc(data: openArray[byte]) {.closure.} =
        got = toStr(data)
      discard loop.addTimer(100) do (id: int):
        cli.connect("127.0.0.1", port)
      let pl = payload
      discard loop.addTimer(800) do (id: int):
        discard cli.send(pl)
      discard loop.addTimer(4000) do (id: int):
        loop.stop()
      loop.run()
      check got == payload
      cli.close()
      srv.close()
      loop.close()

    test "test_dtls_pair_missing_cert":
      let srv = newDtlsPairSocket()
      var raised = false
      try:
        srv.`bind`("127.0.0.1", allocPort())
      except DtlsError:
        raised = true
      check raised
      srv.close()

  suite "dtls_reqrep":

    test "test_dtls_reqrep_basic":
      var replyData = ""
      var requestData = ""
      let loop = newLoop()
      let port = allocPort()
      let rep = newDtlsRepSocket(loop)
      rep.setDtlsServer(dtlsCertFile, dtlsKeyFile)
      rep.`bind`("127.0.0.1", port)
      let req = newDtlsReqSocket(loop)
      req.setDtlsClient(verifyPeer = false)
      rep.onRequest = proc(data: openArray[byte]) {.closure.} =
        requestData = toStr(data)
        discard rep.send("reply: " & requestData)
      req.onReply = proc(data: openArray[byte]) {.closure.} =
        replyData = toStr(data)
      discard loop.addTimer(100) do (id: int):
        req.connect("127.0.0.1", port)
      discard loop.addTimer(800) do (id: int):
        discard req.send("hello")
      discard loop.addTimer(2500) do (id: int):
        loop.stop()
      loop.run()
      check requestData == "hello"
      check replyData == "reply: hello"
      req.close()
      rep.close()
      loop.close()

  suite "dtls_pubsub":

    test "test_dtls_pubsub_basic":
      var received = 0
      let loop = newLoop()
      let port = allocPort()
      let pub = newDtlsPubSocket(loop)
      pub.setDtlsServer(dtlsCertFile, dtlsKeyFile)
      pub.`bind`("127.0.0.1", port)
      let sub = newDtlsSubSocket(loop)
      sub.setDtlsClient(verifyPeer = false)
      sub.onMessage = proc(topic: openArray[byte]; data: openArray[byte]) {.closure.} =
        received += 1
      sub.subscribe("")
      discard loop.addTimer(100) do (id: int):
        sub.connect("127.0.0.1", port)
      discard loop.addTimer(900) do (id: int):
        discard pub.publish("hello")
      discard loop.addTimer(2500) do (id: int):
        loop.stop()
      loop.run()
      check received == 1
      sub.close()
      pub.close()
      loop.close()

  suite "dtls_pushpull":

    test "test_dtls_pushpull_basic":
      var received = 0
      let loop = newLoop()
      let port = allocPort()
      let pull = newDtlsPullSocket(loop)
      pull.setDtlsServer(dtlsCertFile, dtlsKeyFile)
      pull.`bind`("127.0.0.1", port)
      let push = newDtlsPushSocket(loop)
      push.setDtlsClient(verifyPeer = false)
      pull.onMessage = proc(data: openArray[byte]) {.closure.} =
        received += 1
      discard loop.addTimer(100) do (id: int):
        push.connect("127.0.0.1", port)
      discard loop.addTimer(900) do (id: int):
        discard push.send("hello")
      discard loop.addTimer(2500) do (id: int):
        loop.stop()
      loop.run()
      check received == 1
      push.close()
      pull.close()
      loop.close()

  try:
    removeFile(dtlsCertFile)
    removeFile(dtlsKeyFile)
  except OSError:
    discard
