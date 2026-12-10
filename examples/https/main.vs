// HTTPS on both ends: serves on a free local port with a throwaway
// certificate from tls/testing, fetches from it, then fetches a public
// site with the OS's roots.
//
//     vertex run ./examples/https
package main

import "http"
import { Client, Request, Response, serveTlsListener } from "http"
import { TcpListener } from "net"
import { Duration } from "time"
import tls from "tls"
import testing from "tls/testing"
import "task"

async func handler(req: Request) -> Response {
    let alpn = match req.tls() {
        Some(info) => format("{:?}", info.alpn())
        None => "plain".toString()
    }
    Response.fromText(format("hello over TLS, alpn {alpn}\n"))
}

async func main() -> Result<(), http.Error> {
    let ca = testing.Authority.new()
    let listener = TcpListener.bind("127.0.0.1:0").await?
    let port = listener.localAddress()?.port()
    let config = tls.ServerConfig.new(ca.issue(&["localhost"]))
    task.spawn(async {
        let _ = serveTlsListener(listener, config, handler).await
    })

    let local = Client.new().withTls(tls.ClientConfig.new().withRoots(ca.roots()))
    let res = local.get(format("https://localhost:{port}/").asStr()).await?
    print("local:  {} {}", res.status(), res.text()?)

    let web = Client.new().withTimeout(Duration.fromSecs(10))
    let res = web.get("https://www.google.com/").await?
    println("public: {} from www.google.com ({} bytes)", res.status(), res.body().len())
    Ok(())
}
