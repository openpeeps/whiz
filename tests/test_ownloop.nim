## tests/test_ownloop.nim — Tests for loop-less socket constructors.
import whiz/pair
import whiz/pubsub
import whiz/reqrep
import whiz/pushpull
import whiz/clientserver
import whiz/ws
import std/unittest

suite "ownloop":
  test "test_pair_ownloop":
    var received = 0
    let srv = newPairSocket() # owns its loop
    check srv.getLoop() != nil
    srv.`bind`("127.0.0.1", 27301)
    let cli = newPairSocket(srv.getLoop()) # borrow server loop
    srv.onMessage = proc(data: openArray[byte]) = inc received
    discard srv.addTimer(50) do (id: int):
      cli.connect("127.0.0.1", 27301)
    discard srv.addTimer(200) do (id: int):
      discard cli.send("hi")
    discard srv.addTimer(500) do (id: int):
      srv.stop()
    srv.run()
    check received == 1
    cli.close()
    srv.close() # frees the owned loop

  test "test_pair_forwarders":
    let srv = newPairSocket()
    check srv.getLoop() != nil
    check not srv.stopped()
    var fired = 0
    let id = srv.addTimer(20) do (tid: int):
      inc fired
      srv.stop()
    srv.deferCall(proc() = discard)
    srv.pauseTimer(id)
    srv.resumeTimer(id)
    let iv = srv.addInterval(50) do (tid: int):
      discard
    srv.cancelTimer(iv)
    srv.run()
    check fired == 1
    srv.close()

  test "test_pub_split_bind_ownloop":
    var got = ""
    let pub = newPubSocket()
    check pub.getLoop() != nil
    pub.bind("127.0.0.1", 27311)
    let sub = newSubSocket(pub.getLoop())
    sub.onMessage = proc(topic, data: openArray[byte]) =
      got = newString(data.len)
      if data.len > 0: copyMem(addr got[0], unsafeAddr data[0], data.len)
      pub.stop()
    sub.subscribe("hi")
    discard pub.addTimer(50) do (id: int):
      sub.connect("127.0.0.1", 27311)
    discard pub.addTimer(400) do (id: int):
      discard pub.publish("hi there")
    discard pub.addTimer(1500) do (id: int):
      pub.stop()
    pub.run()
    check got == "hi there"
    sub.close()
    pub.close()

  test "test_pub_legacy_bind_ctor":
    let loop = newLoop()
    let pub = newPubSocket(loop, "127.0.0.1", 27312)
    check pub.getLoop() == loop
    discard pub.addTimer(10) do (id: int):
      pub.stop()
    pub.run()
    pub.close()
    loop.close()
    let pub2 = newPubSocket("127.0.0.1", 27313)
    check pub2.getLoop() != nil
    pub2.close()

  test "test_topichub_ownloop":
    let hub = newTopicHub()
    check hub.getLoop() != nil
    var got = 0
    hub.subscribe("a", proc(topic: openArray[byte]; data: openArray[byte]) =
      inc got
      hub.stop())
    hub.publish("abc", "payload")
    discard hub.addTimer(500) do (id: int):
      hub.stop()
    hub.run()
    check got == 1
    hub.close()

  test "test_pushpull_ownloop_forwarders":
    var got = 0
    let push = newPushSocket()
    push.bind("127.0.0.1", 27314)
    let pull = newPullSocket(push.getLoop())
    pull.onMessage = proc(data: openArray[byte]) =
      inc got
      push.stop()
    discard push.addTimer(50) do (id: int):
      pull.connect("127.0.0.1", 27314)
    discard push.addTimer(300) do (id: int):
      discard push.send("task")
    discard push.addTimer(1500) do (id: int):
      push.stop()
    push.run()
    check got == 1
    check push.stopped()
    pull.close()
    push.close()

  test "test_reqrep_ownloop":
    var reply = ""
    let rep = newRepSocket()
    rep.`bind`("127.0.0.1", 27302)
    let req = newReqSocket(rep.getLoop())
    rep.onRequest = proc(data: openArray[byte]) =
      discard rep.send("ok")
    req.onReply = proc(data: openArray[byte]) =
      reply = "ok"
      req.stop()
    discard rep.addTimer(50) do (id: int):
      req.connect("127.0.0.1", 27302)
    discard rep.addTimer(250) do (id: int):
      discard req.send("hi")
    discard rep.addTimer(1500) do (id: int):
      rep.stop()
    rep.run()
    check reply == "ok"
    req.close()
    rep.close()

  test "test_wspair_ownloop":
    var received = 0
    let srv = newWsPairSocket()
    srv.`bind`("127.0.0.1", 27303)
    let cli = newWsPairSocket(srv.getLoop())
    srv.onMessage = proc(data: openArray[byte]) =
      inc received
      srv.stop()
    discard srv.addTimer(100) do (id: int):
      cli.connect("127.0.0.1", 27303)
    discard srv.addTimer(400) do (id: int):
      discard cli.send("hello")
    discard srv.addTimer(1500) do (id: int):
      srv.stop()
    srv.run()
    check received == 1
    cli.close()
    srv.close()

  test "test_clientserver_ownloop_forwarders":
    var reply = ""
    let srv = newServerSocket()
    srv.bind("127.0.0.1", 27315)
    let cli = newClientSocket(srv.getLoop())
    srv.onRequest = proc(client: ServerClient; data: openArray[byte]) =
      discard srv.sendTo(client, "hi")
    cli.onReply = proc(data: openArray[byte]) =
      reply = newString(data.len)
      if data.len > 0: copyMem(addr reply[0], unsafeAddr data[0], data.len)
      srv.stop()
    discard srv.addTimer(50) do (id: int):
      cli.connect("127.0.0.1", 27315)
    discard srv.addTimer(250) do (id: int):
      discard cli.send("hello")
    discard srv.addTimer(1500) do (id: int):
      srv.stop()
    srv.run()
    check reply == "hi"
    cli.close()
    srv.close()
