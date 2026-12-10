// A server and its client in one program: serves on a free local port,
// makes async, concurrent and blocking requests to it, then shuts it down.
//
//     vertex run ./examples/roundtrip
package main

import "http"
import { Client, Request, Response, serveWithShutdown } from "http"
import { Bytes } from "bytes"
import { TcpListener } from "net"
import { Duration } from "time"
import "channel"
import "task"

async func handler(req: Request) -> Response {
    if req.path() == "/echo" {
        return Response.ok().withBody(req.intoBody())
    }
    Response.fromText(format("you asked for {}", req.path()))
}

async func main() -> Result<(), http.Error> {
    let listener = TcpListener.bind("127.0.0.1:0").await?
    let base = format("http://{}", listener.localAddress()?)
    let (stopTx, stopRx) = channel.bounded<()>(1)
    let server = task.spawn(async {
        let stop = Box.pin(async { let _ = stopRx.recv().await })
        serveWithShutdown(listener, handler, stop).await
    })

    let res = http.get(format("{base}/hello").asStr()).await?
    println("GET /hello -> {} {}", res.status(), res.text()?)

    let client = Client.new().withTimeout(Duration.fromSecs(5))
    let echoed = client.post(format("{base}/echo").asStr(), Bytes.from("ping")).await?
    println("POST /echo -> {}", echoed.text()?)

    let (a, b) = task.join(http.get(format("{base}/a").asStr()), http.get(format("{base}/b").asStr())).await
    println("concurrent -> {} | {}", a?.text()?, b?.text()?)

    let url = format("{base}/blocking")
    let text = task.spawnBlocking(func() -> Result<string, http.Error> {
        http.getBlocking(url.asStr())?.text()
    }).await?
    println("blocking -> {text}")

    stopTx.send(()).await.unwrap()
    server.await?
    println("server stopped")
    Ok(())
}
