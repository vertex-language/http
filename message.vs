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

    public func method(&self) -> &Method { &self.method }
    public func url(&self) -> &Url { &self.url }
    public func version(&self) -> Version { self.version }
    public func path(&self) -> &string { self.url.path() }
    public func query(&self) -> Option<&string> { self.url.query() }
    public func headers(&self) -> &HeaderMap { &self.headers }
    public func headersMut(&mut self) -> &mut HeaderMap { &mut self.headers }
    public func header(&self, name: &string) -> Option<&string> { self.headers.get(name) }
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
    public func body(&self) -> &Bytes { &self.body }
    public func intoBody(self) -> Bytes { self.body }

    public func text(&self) -> HttpResult<string> {
        match fromUtf8(self.body.asSlice()) {
            Ok(s) => Ok(String.from(s))
            Err(_) => Err(Error.new(ErrorKind.InvalidUtf8, "response body is not valid UTF-8"))
        }
    }
}
