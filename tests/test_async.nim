## tests/test_async.nim — Asyncdispatch API tests for whiz sockets.
import whiz/pair
import whiz/reqrep
import whiz/pubsub
import whiz/pushpull
import whiz/clientserver
import whiz/radiodish
import whiz/asyncutil
import std/[unittest, asyncdispatch]

var nextPort = 31000
proc allocPort: int = result = nextPort; inc nextPort

suite "async":

  test "async_pair_recv_send":
    proc go() {.async.} =
      let port = allocPort()
      let srv = newPairSocket()
      srv.`bind`("127.0.0.1", port)
      let cli = newPairSocket(srv.getLoop())
      asyncCheck srv.runAsync()
      cli.connect("127.0.0.1", port)
      await sleepAsync(150)
      check cli.send("hello async")
      let msg = await srv.recvAsync(2000)
      check msg == "hello async"
      let backOk = await cli.sendAsync("back")
      check backOk
      srv.stop()
      await sleepAsync(50)
      cli.close()
      srv.close()
    waitFor go()

  test "async_pair_bidirectional":
    proc go() {.async.} =
      let port = allocPort()
      let srv = newPairSocket()
      srv.`bind`("127.0.0.1", port)
      let cli = newPairSocket(srv.getLoop())
      asyncCheck srv.runAsync()
      cli.connect("127.0.0.1", port)
      await sleepAsync(150)
      let fSrv = srv.recvAsync(2000)
      let fCli = cli.recvAsync(2000)
      check cli.send("c-to-s")
      check srv.send("s-to-c")
      let vSrv = await fSrv
      check vSrv == "c-to-s"
      let vCli = await fCli
      check vCli == "s-to-c"
      srv.stop()
      await sleepAsync(30)
      cli.close()
      srv.close()
    waitFor go()

  test "async_reqrep_request":
    proc go() {.async.} =
      let port = allocPort()
      let rep = newRepSocket()
      rep.`bind`("127.0.0.1", port)
      let req = newReqSocket(rep.getLoop())
      asyncCheck rep.runAsync()
      req.connect("127.0.0.1", port)
      await sleepAsync(150)
      let reqFut = req.requestAsync("ping", 2000)
      let r = await rep.recvRequestAsync(2000)
      check r == "ping"
      check rep.send("pong")
      let reply = await reqFut
      check reply == "pong"
      rep.stop()
      await sleepAsync(30)
      req.close()
      rep.close()
    waitFor go()

  test "async_pubsub":
    proc go() {.async.} =
      let port = allocPort()
      let pub = newPubSocket()
      pub.`bind`("127.0.0.1", port)
      let sub = newSubSocket(pub.getLoop())
      asyncCheck pub.runAsync()
      sub.connect("127.0.0.1", port)
      sub.subscribe("news")
      await sleepAsync(400)
      let f = sub.recvAsync(2000)
      check pub.publish("news flash")
      let m = await f
      check m.data == "news flash"
      pub.stop()
      await sleepAsync(30)
      sub.close()
      pub.close()
    waitFor go()

  test "async_pushpull":
    proc go() {.async.} =
      let port = allocPort()
      let pull = newPullSocket()
      pull.`bind`("127.0.0.1", port)
      let push = newPushSocket(pull.getLoop())
      asyncCheck pull.runAsync()
      push.connect("127.0.0.1", port)
      await sleepAsync(150)
      let f = pull.recvAsync(2000)
      check push.send("task-1")
      let taskGot = await f
      check taskGot == "task-1"
      pull.stop()
      await sleepAsync(30)
      push.close()
      pull.close()
    waitFor go()

  test "async_clientserver":
    proc go() {.async.} =
      let port = allocPort()
      let srv = newServerSocket()
      srv.`bind`("127.0.0.1", port)
      let cli = newClientSocket(srv.getLoop())
      asyncCheck srv.runAsync()
      cli.connect("127.0.0.1", port)
      await sleepAsync(150)
      let cliFut = cli.requestAsync("hello srv", 2000)
      let (peer, data) = await srv.recvAsync(2000)
      check data == "hello srv"
      check srv.sendTo(peer, "hello cli")
      let reply = await cliFut
      check reply == "hello cli"
      srv.stop()
      await sleepAsync(30)
      cli.close()
      srv.close()
    waitFor go()

  test "async_radiodish":
    proc go() {.async.} =
      let port = allocPort()
      let dish = newDishSocket()
      dish.`bind`("127.0.0.1", port)
      dish.join("sports")
      let radio = newRadioSocket(dish.getLoop())
      asyncCheck dish.runAsync()
      radio.connect("127.0.0.1", port)
      await sleepAsync(100)
      let f = dish.recvAsync(2000)
      check radio.send("sports", "goal!")
      let m = await f
      check m.group == "sports"
      check m.data == "goal!"
      dish.stop()
      await sleepAsync(30)
      radio.close()
      dish.close()
    waitFor go()

  test "async_recv_timeout":
    proc go() {.async.} =
      let port = allocPort()
      let srv = newPairSocket()
      srv.`bind`("127.0.0.1", port)
      asyncCheck srv.runAsync()
      var timedOut = false
      try:
        discard await srv.recvAsync(120)
      except WhizTimeoutError:
        timedOut = true
      check timedOut
      srv.stop()
      await sleepAsync(30)
      srv.close()
    waitFor go()

  test "async_close_cancels_pending":
    proc go() {.async.} =
      let port = allocPort()
      let srv = newPairSocket()
      srv.`bind`("127.0.0.1", port)
      asyncCheck srv.runAsync()
      let f = srv.recvAsync()
      await sleepAsync(50)
      srv.close()
      var gotClosed = false
      try:
        discard await f
      except WhizClosedError:
        gotClosed = true
      except IOError:
        gotClosed = true
      check gotClosed
      await sleepAsync(30)
    waitFor go()

  test "async_callback_coexists":
    proc go() {.async.} =
      let port = allocPort()
      var cbGot = ""
      let srv = newPairSocket()
      srv.`bind`("127.0.0.1", port)
      srv.onMessage = proc(data: openArray[byte]) {.closure.} =
        cbGot = copyBytesToString(data)
      let cli = newPairSocket(srv.getLoop())
      asyncCheck srv.runAsync()
      cli.connect("127.0.0.1", port)
      await sleepAsync(150)
      let f = srv.recvAsync(2000)
      check cli.send("both paths")
      let vBoth = await f
      check vBoth == "both paths"
      await sleepAsync(50)
      check cbGot == "both paths"
      srv.stop()
      await sleepAsync(30)
      cli.close()
      srv.close()
    waitFor go()
