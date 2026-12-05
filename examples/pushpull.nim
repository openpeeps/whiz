## examples/pushpull.nim — PUSH/PULL pipeline, round-robin over workers.
## Run: nim c -r examples/pushpull.nim
import whiz/pushpull

proc toStr(data: openArray[byte]): string =
  result = newString(data.len)
  if data.len > 0: copyMem(addr result[0], unsafeAddr data[0], data.len)

let push = newPushSocket()
push.`bind`("127.0.0.1", 5553)
let pull = newPullSocket(push.getLoop())

var got = 0
pull.onMessage = proc(data: openArray[byte]) =
  inc got
  echo "worker got: ", toStr(data)
  if got >= 3: push.stop()

discard push.addTimer(50) do (id: int):
  pull.connect("127.0.0.1", 5553)
discard push.addTimer(300) do (id: int):
  discard push.send("task 1")
  discard push.send("task 2")
  discard push.send("task 3")
discard push.addTimer(2000) do (id: int):
  echo "(timeout, got=", got, ")"; push.stop()
push.run()
push.close(); pull.close()
