## tests/test_radiodish.nim — Tests for the RADIO/DISH datagram pattern.
import whiz/radiodish
import powpow/net/udp
import std/unittest

var nextPort = 29800
proc allocPort: int = result = nextPort; inc nextPort

proc toStr(data: openArray[byte]): string =
  result = newString(data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

suite "radiodish":

  test "test_radio_dish_basic":
    var got: seq[string] = @[]
    var gotGroup = ""
    let loop = newLoop()
    let port = allocPort()
    let dish = newDishSocket(loop)
    dish.`bind`("127.0.0.1", port)
    dish.join("news")
    let radio = newRadioSocket(loop)
    dish.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      gotGroup = toStr(group)
      got.add(toStr(data))
    discard loop.addTimer(100) do (id: int):
      radio.connect("127.0.0.1", port)
    discard loop.addTimer(300) do (id: int):
      discard radio.send("news", "hello dish")
    discard loop.addTimer(1000) do (id: int):
      loop.stop()
    loop.run()
    check got == @["hello dish"]
    check gotGroup == "news"
    radio.close()
    dish.close()
    loop.close()

  test "test_dish_group_filtering":
    var sports = 0
    var weather = 0
    var all = 0
    let loop = newLoop()
    let port = allocPort()
    let subSports = newDishSocket(loop)
    subSports.`bind`("127.0.0.1", port)
    subSports.join("sports")
    # Second dish on its own port receives everything via "".
    let portAll = allocPort()
    let subAll = newDishSocket(loop)
    subAll.`bind`("127.0.0.1", portAll)
    subAll.join("")
    let radio = newRadioSocket(loop)
    subSports.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      if toStr(group) == "sports": inc sports else: inc weather
    subAll.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      inc all
    discard loop.addTimer(100) do (id: int):
      radio.connect("127.0.0.1", port)
      radio.connect("127.0.0.1", portAll)
    discard loop.addTimer(300) do (id: int):
      discard radio.send("sports", "goal")
      discard radio.send("weather", "rain")
    discard loop.addTimer(1000) do (id: int):
      loop.stop()
    loop.run()
    check sports == 1
    check weather == 0
    check all == 2
    radio.close()
    subSports.close()
    subAll.close()
    loop.close()

  test "test_dish_leave":
    var got = 0
    let loop = newLoop()
    let port = allocPort()
    let dish = newDishSocket(loop)
    dish.`bind`("127.0.0.1", port)
    dish.join("news")
    let radio = newRadioSocket(loop)
    dish.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      inc got
    discard loop.addTimer(100) do (id: int):
      radio.connect("127.0.0.1", port)
    discard loop.addTimer(300) do (id: int):
      discard radio.send("news", "one")
    discard loop.addTimer(500) do (id: int):
      dish.leave("news")
    discard loop.addTimer(700) do (id: int):
      discard radio.send("news", "two")
    discard loop.addTimer(1200) do (id: int):
      loop.stop()
    loop.run()
    check got == 1
    radio.close()
    dish.close()
    loop.close()

  test "test_radio_broadcast_two_dishes":
    var gotA = 0
    var gotB = 0
    let loop = newLoop()
    let portA = allocPort()
    let portB = allocPort()
    let dishA = newDishSocket(loop)
    dishA.`bind`("127.0.0.1", portA)
    dishA.join("news")
    let dishB = newDishSocket(loop)
    dishB.`bind`("127.0.0.1", portB)
    dishB.join("news")
    let radio = newRadioSocket(loop)
    dishA.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      inc gotA
    dishB.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      inc gotB
    discard loop.addTimer(100) do (id: int):
      radio.connect("127.0.0.1", portA)
      radio.connect("127.0.0.1", portB)
    discard loop.addTimer(300) do (id: int):
      discard radio.send("news", "hello all")
    discard loop.addTimer(1000) do (id: int):
      loop.stop()
    loop.run()
    check gotA == 1
    check gotB == 1
    radio.close()
    dishA.close()
    dishB.close()
    loop.close()

  test "test_radio_malformed_dropped":
    var got = 0
    let loop = newLoop()
    let port = allocPort()
    let dish = newDishSocket(loop)
    dish.`bind`("127.0.0.1", port)
    dish.join("")
    dish.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      inc got
    let raw = connectUdp(loop, "127.0.0.1", port, nil)
    discard loop.addTimer(200) do (id: int):
      discard raw.send(@[1'u8, 2'u8, 3'u8]) # lone non-frame bytes
      discard raw.send(@[0'u8, 1'u8, byte('A')]) # single frame, no MORE group
    discard loop.addTimer(300) do (id: int):
      let radio = newRadioSocket(loop)
      radio.connect("127.0.0.1", port)
      discard radio.send("g", "ok")
      discard loop.addTimer(700) do (id: int):
        radio.close()
    discard loop.addTimer(1200) do (id: int):
      loop.stop()
    loop.run()
    check got == 1
    raw.close()
    dish.close()
    loop.close()

  test "test_radio_oversized_refused":
    let loop = newLoop()
    let radio = newRadioSocket(loop)
    radio.connect("127.0.0.1", allocPort())
    var big = newString(8192)
    for i in 0 ..< big.len: big[i] = 'x'
    check not radio.send("g", big)
    radio.close()
    loop.close()

  test "test_radio_medium_frame":
    var got = ""
    let loop = newLoop()
    let port = allocPort()
    let dish = newDishSocket(loop)
    dish.`bind`("127.0.0.1", port)
    dish.join("big")
    let radio = newRadioSocket(loop)
    dish.onMessage = proc(group, data: openArray[byte]) {.closure.} =
      got = toStr(data)
    var payload = newString(3000)
    for i in 0 ..< payload.len: payload[i] = char(byte(i and 0xFF))
    discard loop.addTimer(100) do (id: int):
      radio.connect("127.0.0.1", port)
    let pl = payload
    discard loop.addTimer(300) do (id: int):
      check radio.send("big", pl)
    discard loop.addTimer(1200) do (id: int):
      loop.stop()
    loop.run()
    check got == payload
    radio.close()
    dish.close()
    loop.close()
