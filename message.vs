// HTTP `Request` and `Response` types and builders.

package http

import { fromUtf8 } from "str"
import { Bytes } from "bytes"
import { Arc } from "sync"
import tls from "tls"
import { IntoUrl } from "url"

/// An HTTP request.
@derive(Clone, Debug)
public struct Request {
    method: Method
    url: Url
    version: Version
    headers: HeaderMap
    body: Bytes
    tlsInfo: Option<Arc<tls.ConnectionInfo>>
}

implement Request {
    public func new(method: Method, url: Url) -> Request {
        Request {
            method,
            url,
            version: Version.Http11,
            headers: HeaderMap.new(),
            body: Bytes.new(),
            tlsInfo: None,
        }
    }

    public func get<U: IntoUrl>(target: U) -> HttpResult<Request> {
        Ok(Request.new(Method.Get, intoRequestUrl(target)?))
    }

    public func head<U: IntoUrl>(target: U) -> HttpResult<Request> {
        Ok(Request.new(Method.Head, intoRequestUrl(target)?))
    }

    public func post<U: IntoUrl>(target: U) -> HttpResult<Request> {
        Ok(Request.new(Method.Post, intoRequestUrl(target)?))
    }

    public func put<U: IntoUrl>(target: U) -> HttpResult<Request> {
        Ok(Request.new(Method.Put, intoRequestUrl(target)?))
    }

    public func delete<U: IntoUrl>(target: U) -> HttpResult<Request> {
        Ok(Request.new(Method.Delete, intoRequestUrl(target)?))
    }

    public func withHeader(var self, name: &string, value: &string) -> Request {
        self.headers.insert(name, value)
        self
    }

    public func withAppendedHeader(var self, name: &string, value: &string) -> Request {
        self.headers.append(name, value)
        self
    }

    public func withBody(var self, body: Bytes) -> Request {
        self.body = body
        self
    }

    public func withTextBody(var self, text: &string) -> Request {
        if !self.headers.containsKey("content-type") {
            self.headers.insert("content-type", "text/plain; charset=utf-8")
        }
        self.body = Bytes.copyFromSlice(text.asBytes())
        self
    }

    /// Sets an HTTP byte `Range` header (RFC 9110 §14.1.2).
    ///
    /// With `end = Some(e)`, requests the inclusive byte range `bytes=start-e`.
    /// With `end = None`, requests all bytes from `start` to the end (`bytes=start-`).
    public func withRange(var self, start: uint64, end: Option<uint64>) -> Request {
        let value = match end {
            Some(e) => format("bytes={start}-{e}")
            None => format("bytes={start}-")
        }
        self.headers.insert("range", value.asStr())
        self
    }

    /// Sets an open-ended byte `Range` header (`bytes={start}-`) to resume from `start`.
    public func withRangeFrom(var self, start: uint64) -> Request {
        self.withRange(start, None)
    }

    public func method(&self) -> &Method { &self.method }
    public func url(&self) -> &Url { &self.url }
    public func version(&self) -> Version { self.version }
    public func path(&self) -> &string { self.url.path() }
    public func query(&self) -> Option<&string> { self.url.query() }
    public func headers(&self) -> &HeaderMap { &self.headers }
    public func headersMut(&mut self) -> &mut HeaderMap { &mut self.headers }
    public func header(&self, name: &string) -> Option<&string> { self.headers.get(name) }
    public func contentRange(&self) -> Option<ContentRange> {
        match self.headers.get("content-range") {
            Some(v) => ContentRange.parse(v)
            None => None
        }
    }
    public func body(&self) -> &Bytes { &self.body }

    /// On a server, what the TLS handshake agreed (version, ALPN, the
    /// client's certificates for mutual TLS), or `None` for plain HTTP.
    public func tls(&self) -> Option<&tls.ConnectionInfo> {
        match &self.tlsInfo {
            Some(info) => Some(&**info)
            None => None
        }
    }
    public func intoBody(self) -> Bytes { self.body }

    public func text(&self) -> HttpResult<string> {
        match fromUtf8(self.body.asSlice()) {
            Ok(s) => Ok(String.from(s))
            Err(_) => Err(Error.new(ErrorKind.InvalidUtf8, "request body is not valid UTF-8"))
        }
    }
}

/// An HTTP response.
@derive(Clone, Debug)
public struct Response {
    status: StatusCode
    version: Version
    headers: HeaderMap
    body: Bytes
    upgrade: Option<UpgradeHook>
}

implement Response {
    public func new(status: StatusCode) -> Response {
        Response {
            status,
            version: Version.Http11,
            headers: HeaderMap.new(),
            body: Bytes.new(),
            upgrade: None,
        }
    }

    /// A `101 Switching Protocols` response to `protocol` (`Connection:
    /// upgrade`, `Upgrade: protocol`). Add the code that takes the connection
    /// over with `withUpgrade`.
    public func switchingProtocols(protocol: &string) -> Response {
        Response.new(StatusCode.SWITCHING_PROTOCOLS)
            .withHeader("connection", "upgrade")
            .withHeader("upgrade", protocol)
    }

    public func ok() -> Response { Response.new(StatusCode.OK) }

    public func fromText(body: string) -> Response {
        var r = Response.new(StatusCode.OK)
        r.headers.insert("content-type", "text/plain; charset=utf-8")
        r.body = Bytes.from(body)
        r
    }

    public func fromBytes(body: Bytes) -> Response {
        var r = Response.new(StatusCode.OK)
        r.headers.insert("content-type", "application/octet-stream")
        r.body = body
        r
    }

    public func notFound() -> Response {
        Response.new(StatusCode.NOT_FOUND).withTextBody("Not Found")
    }

    public func badRequest(message: &string) -> Response {
        Response.new(StatusCode.BAD_REQUEST).withTextBody(message)
    }

    public func redirect(location: &string) -> Response {
        Response.new(StatusCode.FOUND).withHeader("location", location)
    }

    public func withStatus(var self, status: StatusCode) -> Response {
        self.status = status
        self
    }

    public func withHeader(var self, name: &string, value: &string) -> Response {
        self.headers.insert(name, value)
        self
    }

    public func withAppendedHeader(var self, name: &string, value: &string) -> Response {
        self.headers.append(name, value)
        self
    }

    public func withBody(var self, body: Bytes) -> Response {
        self.body = body
        self
    }

    public func withTextBody(var self, text: &string) -> Response {
        if !self.headers.containsKey("content-type") {
            self.headers.insert("content-type", "text/plain; charset=utf-8")
        }
        self.body = Bytes.copyFromSlice(text.asBytes())
        self
    }

    /// Runs `hook` on the connection after this response is written, in
    /// place of more HTTP. Only a `101` response runs its hook; any other
    /// drops it, so a handler can't take a connection over by mistake.
    ///
    /// The hook runs in the connection's task, on the same core under
    /// `http.serve`. The connection closes when the hook returns.
    public func withUpgrade<F: FnOnce(Upgraded) -> Fut + Send + static, Fut: Future<Output = ()> + Send + static>(var self, hook: F) -> Response {
        self.upgrade = Some(UpgradeHook.new(hook))
        self
    }

    /// Whether this response carries an upgrade hook.
    public func hasUpgrade(&self) -> bool { self.upgrade.isSome() }

    public func status(&self) -> StatusCode { self.status }
    public func version(&self) -> Version { self.version }
    public func headers(&self) -> &HeaderMap { &self.headers }
    public func headersMut(&mut self) -> &mut HeaderMap { &mut self.headers }
    public func header(&self, name: &string) -> Option<&string> { self.headers.get(name) }
    public func contentRange(&self) -> Option<ContentRange> {
        match self.headers.get("content-range") {
            Some(v) => ContentRange.parse(v)
            None => None
        }
    }
    public func body(&self) -> &Bytes { &self.body }
    public func intoBody(self) -> Bytes { self.body }

    public func text(&self) -> HttpResult<string> {
        match fromUtf8(self.body.asSlice()) {
            Ok(s) => Ok(String.from(s))
            Err(_) => Err(Error.new(ErrorKind.InvalidUtf8, "response body is not valid UTF-8"))
        }
    }
}

/// Parsed HTTP `Content-Range` header (RFC 9110 §14.4).
///
/// - `bytes 100-199/1000` → `start: Some(100), end: Some(199), total: Some(1000)`
/// - `bytes 100-199/*` → `start: Some(100), end: Some(199), total: None`
/// - `bytes */1000` → `start: None, end: None, total: Some(1000)`
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct ContentRange {
    public start: Option<uint64>
    public end: Option<uint64>
    public total: Option<uint64>
}

implement ContentRange {
    /// Parses a `Content-Range` header value using the `bytes` unit.
    public func parse(value: &string) -> Option<ContentRange> {
        let trimmed = value.trim()
        let Some(sp) = trimmed.find(" ") else {
            return None
        }
        let unit = &trimmed[..sp]
        if !eqIgnoreAsciiCase(unit, "bytes") {
            return None
        }
        let rest = (&trimmed[sp + 1..]).trim()
        let Some(slash) = rest.find("/") else {
            return None
        }
        let rangePart = (&rest[..slash]).trim()
        let totalPart = (&rest[slash + 1..]).trim()

        let total: Option<uint64> = if totalPart == "*" {
            None
        } else {
            match parseUint64Decimal(totalPart) {
                Some(n) => Some(n)
                None => return None
            }
        }

        if rangePart == "*" {
            // Unsatisfied range must include a complete-length.
            if total.isNone() {
                return None
            }
            return Some(ContentRange { start: None, end: None, total })
        }

        let Some(dash) = rangePart.find("-") else {
            return None
        }
        let startStr = (&rangePart[..dash]).trim()
        let endStr = (&rangePart[dash + 1..]).trim()
        let Some(start) = parseUint64Decimal(startStr) else {
            return None
        }
        let Some(end) = parseUint64Decimal(endStr) else {
            return None
        }
        if start > end {
            return None
        }
        if let Some(t) = total {
            if end >= t {
                return None
            }
        }
        Some(ContentRange { start: Some(start), end: Some(end), total })
    }

    /// Number of bytes covered by this range, if both `start` and `end` are present.
    public func len(&self) -> Option<uint64> {
        match (self.start, self.end) {
            (Some(s), Some(e)) => Some(e - s + 1)
            _ => None
        }
    }
}

func parseUint64Decimal(s: &string) -> Option<uint64> {
    let bytes = s.asBytes()
    if bytes.isEmpty() {
        return None
    }
    var n: uint64 = 0
    var i: uint = 0
    while i < bytes.len() {
        let b = bytes[i]
        if b < 48 || b > 57 {
            return None
        }
        let d = (b - 48) as uint64
        if n > (uint64.MAX - d) / 10 {
            return None
        }
        n = n * 10 + d
        i += 1
    }
    Some(n)
}
