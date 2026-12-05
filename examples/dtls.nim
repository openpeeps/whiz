## examples/dtls.nim — PAIR over DTLS 1.2 (ephemeral self-signed cert).
## Requires the openssl CLI to mint a throwaway cert (as in tests).
## Run: nim c -r examples/dtls.nim  (POSIX only)
import whiz/dtls
import std/os

const CertFile = "/tmp/whiz-example-dtls-cert.pem"
const KeyFile = "/tmp/whiz-example-dtls-key.pem"

let rc = execShellCmd("openssl req -x509 -newkey rsa:2048 -nodes " &
  "-keyout " & KeyFile & " -out " & CertFile & " -days 1 " &
  "-subj /CN=localhost 2>/dev/null")
doAssert rc == 0, "openssl cert generation failed"

proc toStr(data: openArray[byte]): string =
  result = newString(data.len)
  if data.len > 0: copyMem(addr result[0], unsafeAddr data[0], data.len)

let srv = newDtlsPairSocket()
srv.setDtlsServer(CertFile, KeyFile)
srv.`bind`("127.0.0.1", 5561)
let cli = newDtlsPairSocket(srv.getLoop())
cli.setDtlsClient(verifyPeer = false)

srv.onMessage = proc(data: openArray[byte]) =
  echo "server got over DTLS: ", toStr(data)
  srv.stop()

discard srv.addTimer(100) do (id: int):
  cli.connect("127.0.0.1", 5561)
discard srv.addTimer(600) do (id: int):
  discard cli.send("hello dtls")
discard srv.addTimer(3000) do (id: int):
  echo "(timeout)"; srv.stop()
srv.run()
cli.close(); srv.close()
try: removeFile(CertFile); removeFile(KeyFile)
except OSError: discard
