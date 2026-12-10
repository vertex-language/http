// HTTP `Request` and `Response` types and builders.

package http

import { fromUtf8 } from "str"
import { Bytes } from "bytes"
import { Arc } from "sync"
import tls from "tls"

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

    public func get(url: &string) -> HttpResult<Request> {
        Ok(Request.new(Method.Get, Url.parse(url)?))
    }

    public func head(url: &string) -> HttpResult<Request> {
        Ok(Request.new(Method.Head, Url.parse(url)?))
    }

    public func post(url: &string) -> HttpResult<Request> {
        Ok(Request.new(Method.Post, Url.parse(url)?))
    }

    public func put(url: &string) -> HttpResult<Request> {
        Ok(Request.new(Method.Put, Url.parse(url)?))
    }

    public func delete(url: &string) -> HttpResult<Request> {
        Ok(Request.new(Method.Delete, Url.parse(url)?))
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
}

implement Response {
    public func new(status: StatusCode) -> Response {
        Response {
            status,
            version: Version.Http11,
            headers: HeaderMap.new(),
            body: Bytes.new(),
        }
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
