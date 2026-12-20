/// Official HTTP/1.1 client and server package for Vertex (`http`).
///
/// Built around a sans-I/O HTTP/1.1 wire codec (`h1.vs`), driving both async
/// (`io.Reader`/`io.Writer`, `net.Listener`) and blocking transports.
///
/// ```vertex
/// import "http"
///
/// // Client
/// let text = http.get("http://example.com").await?.text()?
///
/// // Server
/// async func hello(req: http.Request) -> http.Response {
///     http.Response.fromText(format("hello {}", req.path()))
/// }
/// http.serve(":8080", hello).await?
/// ```
package http

/// Performs an async HTTP GET request using a default `Client`.
public async func get(url: &string) raises Error -> Response {
    Client.new().get(url).await?
}

/// Performs a blocking HTTP GET request without requiring an async runtime.
public func getBlocking(url: &string) raises Error -> Response {
    Client.new().getBlocking(url)?
}
