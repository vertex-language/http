# http

Official HTTP/1.1 client and server package for [Vertex](https://github.com/vertex-language/vertex), built on a sans-I/O wire codec over `std`'s `io`, `bytes`, `net`, and `task`.

## Add to `vs.mod`

```bash
vertex add http --git https://github.com/vertex-language/http --tag v0.1.0
```

## Client

```vertex
import "http"

async func main() -> Result<(), http.Error> {
    let res = http.get("http://127.0.0.1:8080/hello").await?
    println("{} {}", res.status(), res.text()?)
    Ok(())
}
```

Blocking scripts can call `http.getBlocking(url)` or `http.Client.new().sendBlocking(req)` without an async runtime.

## Server

```vertex
import "http"

async func hello(req: http.Request) -> http.Response {
    http.Response.fromText(format("hello {}", req.path()))
}

async func main() -> Result<(), http.Error> {
    http.serve(":8080", hello).await
}
```

Use `http.serveListener` or `http.serveWithShutdown` with any `net.Listener`, or `http.serveConnection` over any `io.Reader + io.Writer` (such as `io.duplex` in tests).

## Testing

```bash
vertex test
```
