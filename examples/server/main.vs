// An HTTP/1.1 server with a few routes, on 127.0.0.1:8080 (or the address
// given as the first argument). Stop it with Ctrl-C.
//
//     vertex run ./examples/server
//     curl 'http://127.0.0.1:8080/greet?ada'
package main

import "env"
import "http"
import { Method, Request, Response, StatusCode } from "http"
import { Bytes } from "bytes"

async func router(req: Request) -> Response {
    let path = req.path()
    if path == "/" {
        return Response.fromText("hello from vertex\n".toString())
    }
    if path == "/health" && *req.method() == Method.Get {
        return Response.ok()
            .withHeader("content-type", "application/json")
            .withBody(Bytes.fromStatic("{\"status\":\"ok\"}\n".asBytes()))
    }
    if path == "/greet" {
        let name = req.query().unwrapOr("world")
        return Response.fromText(format("hi {name}\n"))
    }
    if path == "/echo" && *req.method() == Method.Post {
        return Response.ok()
            .withHeader("content-type", req.header("content-type").unwrapOr("application/octet-stream"))
            .withBody(req.intoBody())
    }
    if path == "/old" {
        return Response.redirect("/greet")
    }
    Response.new(StatusCode.NOT_FOUND).withTextBody("not found\n")
}

async func main() -> Result<(), http.Error> {
    let args = env.args()
    let addr = if args.len() > 1 { args[1].clone() } else { "127.0.0.1:8080".toString() }
    println("listening on http://{addr}")
    http.serve(addr.asStr(), router).await
}
