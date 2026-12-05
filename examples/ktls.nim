## examples/ktls.nim — PAIR over TLS with kernel-TLS offload.
## Best-effort: on Linux kernels with OpenSSL enable-ktls the record
## path moves into the kernel; elsewhere it runs plain userspace TLS.
## Requires the openssl CLI to mint a throwaway cert (as in tests).
## Run: nim c -r examples/ktls.nim
import whiz/pair
import std/os

const CertFile = "/tmp/whiz-example-ktls-cert.pem"
const KeyFile = "/tmp/whiz-example-ktls-key.pem"

let rc = execShellCmd("openssl req -x509 -newkey rsa:2048 -nodes " &
  "-keyout " & KeyFile & " -out " & CertFile & " -days 1 " &
  "-subj /CN=localhost 2>/dev/null")
doAssert rc == 0, "openssl cert generation failed"

proc toStr(data: openArray[byte]): string =
  result = newString(data.len)
  if data.len > 0: copyMem(addr result[0], unsafeAddr data[0], data.len)

echo "kernel kTLS support: ", ktlsSupported()

let srv = newPairSocket()
srv.setTlsServer(CertFile, KeyFile)
srv.setTlsKtlsAuto()
srv.`bind`("127.0.0.1", 5562)
let cli = newPairSocket(srv.getLoop())
cli.setTlsClient(verifyPeer = false)
cli.setTlsKtlsAuto()

srv.onMessage = proc(data: openArray[byte]) =
  echo "server got: ", toStr(data)
  if srv.conn != nil and srv.conn.conn != nil:
    echo "kTLS active (server): ", ktlsActive(srv.conn.conn),
      " tx=", ktlsTxActive(srv.conn.conn),
      " rx=", ktlsRxActive(srv.conn.conn)
  if cli.conn != nil and cli.conn.conn != nil:
    echo "kTLS active (client): ", ktlsActive(cli.conn.conn)
  srv.stop()

discard srv.addTimer(50) do (id: int):
  cli.connect("127.0.0.1", 5562)
discard srv.addTimer(400) do (id: int):
  discard cli.send("hello ktls")
discard srv.addTimer(2000) do (id: int):
  echo "(timeout)"; srv.stop()
srv.run()
cli.close(); srv.close()
try: removeFile(CertFile); removeFile(KeyFile)
except OSError: discard
