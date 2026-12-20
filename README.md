# http

HTTP/1.1 client, thread-per-core async server, HTTPS support, and sans-I/O wire codec for [Vertex](https://github.com/vertex-language/vertex), built on [`tls`](https://github.com/vertex-language/tls) and [`url`](https://github.com/vertex-language/url).

## Installation

Install [Vertex](https://github.com/vertex-language/vertex) if you haven't yet:

```bash
# Linux and macOS
curl -fsSL https://vertex-language.github.io/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://vertex-language.github.io/install.ps1 | iex
```

Then add `http` to your module:

```bash
vertex add http
```

## Usage

```vertex
package main

import "http"
import { Request, Response } from "http"

async func hello(req: Request) -> Response {
    Response.fromText(format("hello {}", req.path()))
}

async func main() raises http.Error {
    http.serve(":8080", hello).await?
}
```

Or add `http` manually in `vs.mod`:

```pkl
deps {
    http = "*"
}
```

### Async and Blocking Client

Fetch `http://` and `https://` URLs with persistent keep-alive helpers, configurable timeouts, and automatic redirect handling (or use `getBlocking` / `sendBlocking` without an async runtime):

```vertex
package main

import "http"
import { Client, Request } from "http"
import { Bytes } from "bytes"
import { Duration } from "time"

async func main() raises http.Error {
    let res = http.get("https://example.com/").await?
    println("{} -> {} bytes", res.status(), res.body().len())

    let client = Client.new()
        .withTimeout(Duration.fromSecs(5))
        .withMaxRedirects(5)

    let req = Request.post("http://127.0.0.1:8080/echo")?
        .withHeader("authorization", "Bearer token")
        .withBody(Bytes.from("hello from vertex"))
    let echoed = client.send(req).await?
    println("echoed: {}", echoed.text()?)
}
```

### Serving HTTPS

Serve TLS 1.3 with `http.serveTls` and a `tls.ServerConfig`, or supply custom trusted roots on the client with `Client.withTls`:

```vertex
import "http"
import tls from "tls"

async func hello(req: http.Request) -> http.Response {
    let version = match req.tls() {
        Some(info) => format("{:?}", info.version())
        None => "plain".toString()
    }
    http.Response.fromText(format("hello over {version}"))
}

async func main() raises http.Error {
    let identity = tls.Identity.fromPemFiles("fullchain.pem", "privkey.pem")?
    http.serveTls("0.0.0.0:443", tls.ServerConfig.new(identity), hello).await?
}
```

## Examples

```bash
vertex run ./examples/roundtrip    # a server and its client in one program
vertex run ./examples/codec        # the sans-I/O codec without sockets
vertex run ./examples/server       # serves on 127.0.0.1:8080 until Ctrl-C
vertex run ./examples/client -- https://www.google.com/
vertex run ./examples/https        # an HTTPS server and client in one program
```

## Testing

```bash
vertex test
```

## Benchmarks

Everything runs on localhost against a Go server, so no network is needed.
Start the server in one terminal (it writes a throwaway CA to `-ca`):

```bash
cd benches/server && go run . -ca /tmp/vertex-bench-ca.pem
```

Then, in another, run the Vertex client, curl and Go's client over the same
workloads:

```bash
vertex run --release ./benches/httpbench          # all workloads
vertex run --release ./benches/httpbench -- https # only names containing "https"
sh benches/curl.sh
cd benches/server && go run . -client -ca /tmp/vertex-bench-ca.pem
```

`FRESH_COUNT` sets how many new HTTPS connections the fresh-connection
workloads open (500 by default).
