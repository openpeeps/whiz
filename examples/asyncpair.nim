## examples/asyncpair.nim — PAIR with asyncdispatch awaitables.
## Run: nim c -r examples/asyncpair.nim
import whiz/pair
import std/asyncdispatch

proc main() {.async.} =
  let srv = newPairSocket()
  srv.`bind`("127.0.0.1", 5571)
  let cli = newPairSocket(srv.getLoop())
  asyncCheck srv.runAsync()
  cli.connect("127.0.0.1", 5571)
  await sleepAsync(150)
  let pending = srv.recvAsync(2000)
  doAssert cli.send("hello async")
  let msg = await pending
  echo "server got: ", msg
  let backPending = cli.recvAsync(2000)
  doAssert srv.send("hello back")
  echo "client got: ", await backPending
  srv.stop()
  await sleepAsync(30)
  cli.close()
  srv.close()

waitFor main()
