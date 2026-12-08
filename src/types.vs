//! Core HTTP types: `Method`, `Version`, `StatusCode`, and `HeaderMap`.

package http

import { Debug, Display, Formatter, Result as FmtResult } from "fmt"

/// Case-insensitive ASCII equality.
package func eqIgnoreAsciiCase(a: &string, b: &string) -> bool {
    let ab = a.asBytes()
    let bb = b.asBytes()
    if ab.len() != bb.len() {
        return false
    }
    var i: uint = 0
    while i < ab.len() {
        var ca = ab[i]
        var cb = bb[i]
        if ca >= 65 && ca <= 90 { ca += 32 }
        if cb >= 65 && cb <= 90 { cb += 32 }
        if ca != cb {
            return false
        }
        i += 1
    }
    true
}

package func toAsciiLower(s: &string) -> string {
    let bytes = s.asBytes()
    var hasUpper = false
    var i: uint = 0
    while i < bytes.len() {
        let c = bytes[i]
        if c >= 65 && c <= 90 {
            hasUpper = true
            break
        }
        i += 1
    }
    if !hasUpper {
        return String.from(s)
    }
    var out = String.withCapacity(bytes.len())
    i = 0
    while i < bytes.len() {
        var c = bytes[i]
        if c >= 65 && c <= 90 { c += 32 }
        out.push(c as char)
        i += 1
    }
    out
}

package func containsIgnoreAsciiCase(haystack: &string, needle: &string) -> bool {
    let hb = haystack.asBytes()
    let nb = needle.asBytes()
    if nb.len() == 0 { return true }
    if nb.len() > hb.len() { return false }
    var i: uint = 0
    let limit = hb.len() - nb.len()
    while i <= limit {
        var matched = true
        var j: uint = 0
        while j < nb.len() {
            var ca = hb[i + j]
            var cb = nb[j]
            if ca >= 65 && ca <= 90 { ca += 32 }
            if cb >= 65 && cb <= 90 { cb += 32 }
            if ca != cb {
                matched = false
                break
            }
            j += 1
        }
        if matched { return true }
        i += 1
    }
    false
}

/// Checks RFC 9110 token characters (tchar).
package func isValidToken(s: &string) -> bool {
    let bytes = s.asBytes()
    if bytes.len() == 0 { return false }
    var i: uint = 0
    while i < bytes.len() {
        let b = bytes[i]
        let ok = (b >= 48 && b <= 57) // 0-9
            || (b >= 65 && b <= 90)   // A-Z
            || (b >= 97 && b <= 122)  // a-z
            || b == 33 || b == 35 || b == 36 || b == 37 || b == 38 || b == 39
            || b == 42 || b == 43 || b == 45 || b == 46 || b == 94 || b == 95
            || b == 96 || b == 124 || b == 126
        if !ok { return false }
        i += 1
    }
    true
}

/// Checks that a header value contains no CR, LF, or NUL bytes (CRLF injection guard).
package func isValidHeaderValue(s: &string) -> bool {
    let bytes = s.asBytes()
    var i: uint = 0
    while i < bytes.len() {
        let b = bytes[i]
        if b == 0 || b == 10 || b == 13 {
            return false
        }
        i += 1
    }
    true
}

/// HTTP request method (RFC 9110 §9).
@derive(Clone, PartialEq, Eq, Debug)
public enum Method {
    Get
    Head
    Post
    Put
    Delete
    Patch
    Options
    Connect
    Trace
    Custom(string)
}

implement Method {
    public func parse(s: &string) -> HttpResult<Method> {
        if !isValidToken(s) {
            return Err(Error.fromString(ErrorKind.InvalidMethod, format("invalid HTTP method `{s}`")))
        }
        if s == "GET" { return Ok(Method.Get) }
        if s == "HEAD" { return Ok(Method.Head) }
        if s == "POST" { return Ok(Method.Post) }
        if s == "PUT" { return Ok(Method.Put) }
        if s == "DELETE" { return Ok(Method.Delete) }
        if s == "PATCH" { return Ok(Method.Patch) }
        if s == "OPTIONS" { return Ok(Method.Options) }
        if s == "CONNECT" { return Ok(Method.Connect) }
        if s == "TRACE" { return Ok(Method.Trace) }
        Ok(Method.Custom(String.from(s)))
    }

    public func asStr(&self) -> &string {
        match self {
            Method.Get => "GET"
            Method.Head => "HEAD"
            Method.Post => "POST"
            Method.Put => "PUT"
            Method.Delete => "DELETE"
            Method.Patch => "PATCH"
            Method.Options => "OPTIONS"
            Method.Connect => "CONNECT"
            Method.Trace => "TRACE"
            Method.Custom(s) => s.asStr()
        }
    }
}

implement Display for Method {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(self.asStr())
    }
}

/// HTTP protocol version.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum Version {
    Http10
    Http11
}

implement Version {
    public func parse(s: &string) -> HttpResult<Version> {
        if s == "HTTP/1.1" {
            Ok(Version.Http11)
        } else if s == "HTTP/1.0" {
            Ok(Version.Http10)
        } else {
            Err(Error.fromString(ErrorKind.InvalidHttp, format("unsupported HTTP version `{s}`")))
        }
    }

    public func asStr(&self) -> &static string {
        match *self {
            Version.Http10 => "HTTP/1.0"
            Version.Http11 => "HTTP/1.1"
        }
    }
}

implement Display for Version {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(self.asStr())
    }
}

/// An HTTP response status code (100–999).
@derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)
public struct StatusCode {
    code: uint16
}

implement StatusCode {
    public const CONTINUE: StatusCode = StatusCode { code: 100 }
    public const SWITCHING_PROTOCOLS: StatusCode = StatusCode { code: 101 }
    public const OK: StatusCode = StatusCode { code: 200 }
    public const CREATED: StatusCode = StatusCode { code: 201 }
    public const ACCEPTED: StatusCode = StatusCode { code: 202 }
    public const NO_CONTENT: StatusCode = StatusCode { code: 204 }
    public const PARTIAL_CONTENT: StatusCode = StatusCode { code: 206 }
    public const MOVED_PERMANENTLY: StatusCode = StatusCode { code: 301 }
    public const FOUND: StatusCode = StatusCode { code: 302 }
    public const SEE_OTHER: StatusCode = StatusCode { code: 303 }
    public const NOT_MODIFIED: StatusCode = StatusCode { code: 304 }
    public const TEMPORARY_REDIRECT: StatusCode = StatusCode { code: 307 }
    public const PERMANENT_REDIRECT: StatusCode = StatusCode { code: 308 }
    public const BAD_REQUEST: StatusCode = StatusCode { code: 400 }
    public const UNAUTHORIZED: StatusCode = StatusCode { code: 401 }
    public const FORBIDDEN: StatusCode = StatusCode { code: 403 }
    public const NOT_FOUND: StatusCode = StatusCode { code: 404 }
    public const METHOD_NOT_ALLOWED: StatusCode = StatusCode { code: 405 }
    public const REQUEST_TIMEOUT: StatusCode = StatusCode { code: 408 }
    public const CONFLICT: StatusCode = StatusCode { code: 409 }
    public const GONE: StatusCode = StatusCode { code: 410 }
    public const LENGTH_REQUIRED: StatusCode = StatusCode { code: 411 }
    public const PAYLOAD_TOO_LARGE: StatusCode = StatusCode { code: 413 }
    public const TOO_MANY_REQUESTS: StatusCode = StatusCode { code: 429 }
    public const INTERNAL_SERVER_ERROR: StatusCode = StatusCode { code: 500 }
    public const NOT_IMPLEMENTED: StatusCode = StatusCode { code: 501 }
    public const BAD_GATEWAY: StatusCode = StatusCode { code: 502 }
    public const SERVICE_UNAVAILABLE: StatusCode = StatusCode { code: 503 }
    public const GATEWAY_TIMEOUT: StatusCode = StatusCode { code: 504 }

    public func fromUint16(code: uint16) -> HttpResult<StatusCode> {
        if code < 100 || code >= 1000 {
            return Err(Error.fromString(ErrorKind.InvalidStatus, format("invalid HTTP status code {code}")))
        }
        Ok(StatusCode { code })
    }

    public func asUint16(&self) -> uint16 { self.code }
    public func isInformational(&self) -> bool { self.code >= 100 && self.code < 200 }
    public func isSuccess(&self) -> bool { self.code >= 200 && self.code < 300 }
    public func isRedirection(&self) -> bool { self.code >= 300 && self.code < 400 }
    public func isClientError(&self) -> bool { self.code >= 400 && self.code < 500 }
    public func isServerError(&self) -> bool { self.code >= 500 && self.code < 600 }

    public func canonicalReason(&self) -> &static string {
        match self.code {
            100 => "Continue"
            101 => "Switching Protocols"
            200 => "OK"
            201 => "Created"
            202 => "Accepted"
            204 => "No Content"
            206 => "Partial Content"
            301 => "Moved Permanently"
            302 => "Found"
            303 => "See Other"
            304 => "Not Modified"
            307 => "Temporary Redirect"
            308 => "Permanent Redirect"
            400 => "Bad Request"
            401 => "Unauthorized"
            403 => "Forbidden"
            404 => "Not Found"
            405 => "Method Not Allowed"
            408 => "Request Timeout"
            409 => "Conflict"
            410 => "Gone"
            411 => "Length Required"
            413 => "Payload Too Large"
            429 => "Too Many Requests"
            500 => "Internal Server Error"
            501 => "Not Implemented"
            502 => "Bad Gateway"
            503 => "Service Unavailable"
            504 => "Gateway Timeout"
            _ => ""
        }
    }
}

implement Display for StatusCode {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        let reason = self.canonicalReason()
        if reason.isEmpty() {
            f.writeStr(format("{}", self.code).asStr())
        } else {
            f.writeStr(format("{} {reason}", self.code).asStr())
        }
    }
}

/// One header field `(name, value)` in a `HeaderMap`.
@derive(Clone, PartialEq, Eq, Debug)
public struct HeaderField {
    public name: string
    public value: string
}

/// A list of HTTP headers with case-insensitive lookup and multi-value support.
@derive(Clone, PartialEq, Eq, Debug)
public struct HeaderMap {
    fields: Vec<HeaderField>
}

implement HeaderMap {
    public func new() -> HeaderMap {
        HeaderMap { fields: Vec.new() }
    }

    public func len(&self) -> uint { self.fields.len() }
    public func isEmpty(&self) -> bool { self.fields.isEmpty() }

    /// Replaces any existing entries with `name` (case-insensitive) in place
    /// and inserts `(name, value)` without allocating a replacement `Vec`.
    public func insert(&mut self, name: &string, value: &string) {
        var replaced = false
        var i: uint = 0
        while i < self.fields.len() {
            if eqIgnoreAsciiCase(self.fields[i].name.asStr(), name) {
                if !replaced {
                    self.fields[i].value = String.from(value)
                    replaced = true
                    i += 1
                } else {
                    let _ = self.fields.remove(i)
                }
            } else {
                i += 1
            }
        }
        if !replaced {
            self.fields.push(HeaderField {
                name: toAsciiLower(name),
                value: String.from(value),
            })
        }
    }

    /// Appends `(name, value)` without removing existing entries with the same
    /// name (useful for `Set-Cookie` and multi-value headers).
    public func append(&mut self, name: &string, value: &string) {
        self.fields.push(HeaderField {
            name: toAsciiLower(name),
            value: String.from(value),
        })
    }

    /// Returns the first header value matching `name` (case-insensitive).
    public func get(&self, name: &string) -> Option<&string> {
        var i: uint = 0
        while i < self.fields.len() {
            if eqIgnoreAsciiCase(self.fields[i].name.asStr(), name) {
                return Some(self.fields[i].value.asStr())
            }
            i += 1
        }
        None
    }

    /// Returns all header values matching `name` (case-insensitive).
    public func getAll(&self, name: &string) -> Vec<&string> {
        var out: Vec<&string> = Vec.new()
        var i: uint = 0
        while i < self.fields.len() {
            if eqIgnoreAsciiCase(self.fields[i].name.asStr(), name) {
                out.push(self.fields[i].value.asStr())
            }
            i += 1
        }
        out
    }

    public func containsKey(&self, name: &string) -> bool {
        self.get(name).isSome()
    }

    /// Removes all entries matching `name` (case-insensitive) in place.
    public func remove(&mut self, name: &string) {
        var i: uint = 0
        while i < self.fields.len() {
            if eqIgnoreAsciiCase(self.fields[i].name.asStr(), name) {
                let _ = self.fields.remove(i)
            } else {
                i += 1
            }
        }
    }

    /// All header fields in insertion order.
    public func entries(&self) -> &[HeaderField] {
        self.fields.asSlice()
    }
}
