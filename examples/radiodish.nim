## examples/radiodish.nim — RADIO/DISH datagram broadcast over UDP.
## Run: nim c -r examples/radiodish.nim
import whiz/radiodish

proc toStr(data: openArray[byte]): string =
  result = newString(data.len)
  if data.len > 0: copyMem(addr result[0], unsafeAddr data[0], data.len)

let dish = newDishSocket()
dish.`bind`("127.0.0.1", 5563)
dish.join("sports")
dish.join("news")
let radio = newRadioSocket(dish.getLoop())

dish.onMessage = proc(group, data: openArray[byte]) =
  echo "dish got [", toStr(group), "]: ", toStr(data)

discard dish.addTimer(100) do (id: int):
  radio.connect("127.0.0.1", 5563)
discard dish.addTimer(300) do (id: int):
  discard radio.send("sports", "goal!")
  discard radio.send("weather", "rain") # no dish joined: dropped
  discard radio.send("news", "headline")
discard dish.addTimer(500) do (id: int):
  dish.leave("news")
discard dish.addTimer(600) do (id: int):
  discard radio.send("news", "second") # left: dropped
discard dish.addTimer(1000) do (id: int):
  dish.stop()
discard dish.addTimer(2000) do (id: int):
  echo "(timeout)"; dish.stop()
dish.run()
radio.close(); dish.close()
