// Core HTTP types: `Method`, `Version`, `StatusCode`, and zero-copy inline
// `HeaderMap`.

package http

import { fromUtf8, fromUtf8Unchecked } from "str"
import { Bytes } from "bytes"
import { Debug, Display, Formatter, Result as FmtResult } from "fmt"
import { copyNonoverlapping } from "ptr"

/// Case-insensitive ASCII equality on byte slices.
internal func eqIgnoreAsciiCaseBytes(ab: &[uint8], bb: &[uint8]) -> bool {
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

/// Case-insensitive ASCII equality.
internal func eqIgnoreAsciiCase(a: &string, b: &string) -> bool {
    eqIgnoreAsciiCaseBytes(a.asBytes(), b.asBytes())
}

internal func toAsciiLower(s: &string) -> string {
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

internal func containsIgnoreAsciiCaseBytes(hb: &[uint8], nb: &[uint8]) -> bool {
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

internal func containsIgnoreAsciiCase(haystack: &string, needle: &string) -> bool {
    containsIgnoreAsciiCaseBytes(haystack.asBytes(), needle.asBytes())
}

/// 256-byte RFC 9110 `tchar` lookup table (1 = valid token byte, 0 = invalid).
/// Replaces a 20-branch predicate chain (~1 KB of code) with one table load.
const TOKEN_TABLE: [uint8; 256] = [
    // 0..31: control chars
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    // 32..47: SP ! " # $ % & ' ( ) * + , - . /
    0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0,
    // 48..63: 0-9 : ; < = > ?
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0,
    // 64..79: @ A-O
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    // 80..95: P-Z [ \ ] ^ _
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1,
    // 96..111: ` a-o
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    // 112..127: p-z { | } ~ DEL
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0,
    // 128..255: non-ASCII
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]

/// Checks RFC 9110 token characters (tchar) on a byte slice via O(1) lookup table.
internal func isValidTokenBytes(bytes: &[uint8]) -> bool {
    let len = bytes.len()
    if len == 0 { return false }
    var i: uint = 0
    while i < len {
        if TOKEN_TABLE[bytes[i] as uint] == 0 {
            return false
        }
        i += 1
    }
    true
}

/// Checks RFC 9110 token characters (tchar).
internal func isValidToken(s: &string) -> bool {
    isValidTokenBytes(s.asBytes())
}

/// SWAR helper: returns non-zero if any byte in `word` is `0x00`.
internal func swarHasZero(word: uint64) -> uint64 {
    word.wrappingSub(0x0101010101010101) & !word & 0x8080808080808080
}

/// Loads 8 unaligned bytes from `ptr` as a little-endian `uint64`.
internal unsafe func loadU64Unaligned(ptr: *const uint8) -> uint64 {
    var word: uint64 = 0
    unsafe { copyNonoverlapping(ptr, &mut word as *mut uint64 as *mut uint8, 8) }
    word
}

/// Checks that a header value contains no CR, LF, or NUL bytes (CRLF injection
/// guard), processing 8 bytes per iteration with 64-bit SWAR.
internal func isValidHeaderValueBytes(bytes: &[uint8]) -> bool {
    let len = bytes.len()
    let base = bytes.asPtr()
    var i: uint = 0
    while i + 8 <= len {
        let w = unsafe { loadU64Unaligned(base.add(i)) }
        let bad = swarHasZero(w)
            | swarHasZero(w ^ 0x0A0A0A0A0A0A0A0A)
            | swarHasZero(w ^ 0x0D0D0D0D0D0D0D0D)
        if bad != 0 {
            return false
        }
        i += 8
    }
    while i < len {
        let b = bytes[i]
        if b == 0 || b == 10 || b == 13 {
            return false
        }
        i += 1
    }
    true
}

/// Single-pass 64-bit SWAR validator checking both UTF-8 validity and absence
/// of NUL/CR/LF in one 8-byte-per-iteration loop.
internal func validateHeaderValueFast(bytes: &[uint8]) -> bool {
    let len = bytes.len()
    let base = bytes.asPtr()
    var i: uint = 0
    var hasNonAscii = false
    while i + 8 <= len {
        let w = unsafe { loadU64Unaligned(base.add(i)) }
        if (w & 0x8080808080808080) != 0 {
            hasNonAscii = true
        }
        let bad = swarHasZero(w)
            | swarHasZero(w ^ 0x0A0A0A0A0A0A0A0A)
            | swarHasZero(w ^ 0x0D0D0D0D0D0D0D0D)
        if bad != 0 {
            return false
        }
        i += 8
    }
    while i < len {
        let b = bytes[i]
        if b == 0 || b == 10 || b == 13 {
            return false
        }
        if b >= 128 {
            hasNonAscii = true
        }
        i += 1
    }
    if hasNonAscii {
        return fromUtf8(bytes).isOk()
    }
    true
}

/// Checks that a header value contains no CR, LF, or NUL bytes (CRLF injection guard).
internal func isValidHeaderValue(s: &string) -> bool {
    isValidHeaderValueBytes(s.asBytes())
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
        let b = s.asBytes()
        if b.len() == 3 {
            if b[0] == 71 && b[1] == 69 && b[2] == 84 { return Ok(Method.Get) }
            if b[0] == 80 && b[1] == 85 && b[2] == 84 { return Ok(Method.Put) }
        } else if b.len() == 4 {
            if b[0] == 80 && b[1] == 79 && b[2] == 83 && b[3] == 84 { return Ok(Method.Post) }
            if b[0] == 72 && b[1] == 69 && b[2] == 65 && b[3] == 68 { return Ok(Method.Head) }
        } else if s == "DELETE" {
            return Ok(Method.Delete)
        } else if s == "PATCH" {
            return Ok(Method.Patch)
        } else if s == "OPTIONS" {
            return Ok(Method.Options)
        } else if s == "CONNECT" {
            return Ok(Method.Connect)
        } else if s == "TRACE" {
            return Ok(Method.Trace)
        }
        if !isValidTokenBytes(b) {
            return Err(Error.fromString(ErrorKind.InvalidMethod, format("invalid HTTP method `{s}`")))
        }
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
    public const RANGE_NOT_SATISFIABLE: StatusCode = StatusCode { code: 416 }
    public const UPGRADE_REQUIRED: StatusCode = StatusCode { code: 426 }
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
            416 => "Range Not Satisfiable"
            426 => "Upgrade Required"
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

/// Fast 1-byte tag for common HTTP header names, enabling O(1) tag equality
/// and zero-copy canonical name storage.
@derive(Clone, Copy, PartialEq, Eq, Debug)
internal enum HeaderKind {
    Host
    Connection
    ContentLength
    TransferEncoding
    ContentType
    Date
    Location
    UserAgent
    Accept
    AcceptEncoding
    SetCookie
    Authorization
    CacheControl
    Server
    Cookie
    Other
}

implement HeaderKind {
    internal func fromBytes(b: &[uint8]) -> HeaderKind {
        let len = b.len()
        if len == 4 {
            if eqIgnoreAsciiCaseBytes(b, "host".asBytes()) { return HeaderKind.Host }
            if eqIgnoreAsciiCaseBytes(b, "date".asBytes()) { return HeaderKind.Date }
        } else if len == 6 {
            if eqIgnoreAsciiCaseBytes(b, "accept".asBytes()) { return HeaderKind.Accept }
            if eqIgnoreAsciiCaseBytes(b, "server".asBytes()) { return HeaderKind.Server }
            if eqIgnoreAsciiCaseBytes(b, "cookie".asBytes()) { return HeaderKind.Cookie }
        } else if len == 8 {
            if eqIgnoreAsciiCaseBytes(b, "location".asBytes()) { return HeaderKind.Location }
        } else if len == 10 {
            if eqIgnoreAsciiCaseBytes(b, "connection".asBytes()) { return HeaderKind.Connection }
            if eqIgnoreAsciiCaseBytes(b, "user-agent".asBytes()) { return HeaderKind.UserAgent }
            if eqIgnoreAsciiCaseBytes(b, "set-cookie".asBytes()) { return HeaderKind.SetCookie }
        } else if len == 12 {
            if eqIgnoreAsciiCaseBytes(b, "content-type".asBytes()) { return HeaderKind.ContentType }
        } else if len == 13 {
            if eqIgnoreAsciiCaseBytes(b, "authorization".asBytes()) { return HeaderKind.Authorization }
            if eqIgnoreAsciiCaseBytes(b, "cache-control".asBytes()) { return HeaderKind.CacheControl }
        } else if len == 14 {
            if eqIgnoreAsciiCaseBytes(b, "content-length".asBytes()) { return HeaderKind.ContentLength }
        } else if len == 15 {
            if eqIgnoreAsciiCaseBytes(b, "accept-encoding".asBytes()) { return HeaderKind.AcceptEncoding }
        } else if len == 17 {
            if eqIgnoreAsciiCaseBytes(b, "transfer-encoding".asBytes()) { return HeaderKind.TransferEncoding }
        }
        HeaderKind.Other
    }

    internal func fromName(s: &string) -> HeaderKind {
        HeaderKind.fromBytes(s.asBytes())
    }

    internal func canonicalName(self) -> &static string {
        match self {
            HeaderKind.Host => "host"
            HeaderKind.Connection => "connection"
            HeaderKind.ContentLength => "content-length"
            HeaderKind.TransferEncoding => "transfer-encoding"
            HeaderKind.ContentType => "content-type"
            HeaderKind.Date => "date"
            HeaderKind.Location => "location"
            HeaderKind.UserAgent => "user-agent"
            HeaderKind.Accept => "accept"
            HeaderKind.AcceptEncoding => "accept-encoding"
            HeaderKind.SetCookie => "set-cookie"
            HeaderKind.Authorization => "authorization"
            HeaderKind.CacheControl => "cache-control"
            HeaderKind.Server => "server"
            HeaderKind.Cookie => "cookie"
            HeaderKind.Other => ""
        }
    }
}

/// One owned header field `(name, value)` returned by `HeaderMap.entries()`.
@derive(Clone, PartialEq, Eq, Debug)
public struct HeaderField {
    public name: string
    public value: string
}

@derive(Clone)
enum HeaderNameStorage {
    Known(HeaderKind)
    Span(uint32, uint32)
    Custom(SmallStr)
}

@derive(Clone)
enum HeaderValueStorage {
    Span(uint32, uint32)
    Inline([uint8; 30], uint8)
    Owned(string)
}

implement HeaderValueStorage {
    func fromStr(s: &string) -> HeaderValueStorage {
        let bytes = s.asBytes()
        let len = bytes.len()
        if len <= SMALL_STR_CAP {
            var buf: [uint8; 30] = [0; 30]
            var i: uint = 0
            while i < len {
                buf[i] = bytes[i]
                i += 1
            }
            return HeaderValueStorage.Inline(buf, len as uint8)
        }
        HeaderValueStorage.Owned(String.from(s))
    }
}

@derive(Clone)
struct HeaderSlot {
    kind: HeaderKind
    name: HeaderNameStorage
    value: HeaderValueStorage
}

func emptySlot() -> HeaderSlot {
    HeaderSlot {
        kind: HeaderKind.Other,
        name: HeaderNameStorage.Known(HeaderKind.Other),
        value: HeaderValueStorage.Span(0, 0),
    }
}

const INLINE_HEADERS: uint = 8

/// A list of HTTP headers with case-insensitive lookup, multi-value support,
/// 8 inline slots (zero heap allocation for typical requests/responses), and
/// zero-copy `Bytes` spans for wire-parsed headers.
@derive(Clone)
public struct HeaderMap {
    rawHead: Bytes
    inlineCount: uint8
    inline: [HeaderSlot; 8]
    overflow: Vec<HeaderSlot>
}

implement HeaderMap {
    public func new() -> HeaderMap {
        HeaderMap {
            rawHead: Bytes.new(),
            inlineCount: 0,
            inline: [
                emptySlot(), emptySlot(), emptySlot(), emptySlot(),
                emptySlot(), emptySlot(), emptySlot(), emptySlot(),
            ],
            overflow: Vec.new(),
        }
    }

    internal func withRawHead(rawHead: Bytes) -> HeaderMap {
        HeaderMap {
            rawHead,
            inlineCount: 0,
            inline: [
                emptySlot(), emptySlot(), emptySlot(), emptySlot(),
                emptySlot(), emptySlot(), emptySlot(), emptySlot(),
            ],
            overflow: Vec.new(),
        }
    }

    internal func setRawHead(&mut self, rawHead: Bytes) {
        self.rawHead = rawHead
    }

    public func len(&self) -> uint {
        (self.inlineCount as uint) + self.overflow.len()
    }

    public func isEmpty(&self) -> bool {
        self.inlineCount == 0 && self.overflow.isEmpty()
    }

    func slotAt(&self, idx: uint) -> &HeaderSlot {
        let ic = self.inlineCount as uint
        if idx < ic {
            &self.inline[idx]
        } else {
            &self.overflow[idx - ic]
        }
    }

    func slotName(&self, slot: &HeaderSlot) -> &string {
        match &slot.name {
            HeaderNameStorage.Known(k) => k.canonicalName()
            HeaderNameStorage.Span(off, len) => {
                let s = *off as uint
                let e = s + (*len as uint)
                unsafe { fromUtf8Unchecked(&self.rawHead.asSlice()[s..e]) }
            }
            HeaderNameStorage.Custom(s) => s.asStr()
        }
    }

    func slotValue(&self, slot: &HeaderSlot) -> &string {
        match &slot.value {
            HeaderValueStorage.Span(off, len) => {
                let s = *off as uint
                let e = s + (*len as uint)
                unsafe { fromUtf8Unchecked(&self.rawHead.asSlice()[s..e]) }
            }
            HeaderValueStorage.Inline(buf, len) => {
                unsafe { fromUtf8Unchecked(&buf[0..(*len as uint)]) }
            }
            HeaderValueStorage.Owned(s) => s.asStr()
        }
    }

    func slotMatches(&self, slot: &HeaderSlot, kind: HeaderKind, name: &string) -> bool {
        if kind != HeaderKind.Other {
            slot.kind == kind
        } else {
            slot.kind == HeaderKind.Other && eqIgnoreAsciiCase(self.slotName(slot), name)
        }
    }

    func pushSlot(&mut self, slot: HeaderSlot) {
        let ic = self.inlineCount as uint
        if ic < INLINE_HEADERS {
            self.inline[ic] = slot
            self.inlineCount += 1
        } else {
            self.overflow.push(slot)
        }
    }

    func removeAt(&mut self, idx: uint) {
        let ic = self.inlineCount as uint
        if idx < ic {
            var j = idx
            while j + 1 < ic {
                self.inline[j] = self.inline[j + 1].clone()
                j += 1
            }
            if !self.overflow.isEmpty() {
                self.inline[ic - 1] = self.overflow.remove(0)
            } else {
                self.inline[ic - 1] = emptySlot()
                self.inlineCount -= 1
            }
        } else {
            let _ = self.overflow.remove(idx - ic)
        }
    }

    /// Appends a wire-parsed zero-copy header span into `self.rawHead`.
    internal func appendSpan(
        &mut self,
        kind: HeaderKind,
        nameOff: uint32,
        nameLen: uint32,
        valOff: uint32,
        valLen: uint32,
    ) {
        let name = if kind != HeaderKind.Other {
            HeaderNameStorage.Known(kind)
        } else {
            HeaderNameStorage.Span(nameOff, nameLen)
        }
        self.pushSlot(HeaderSlot {
            kind,
            name,
            value: HeaderValueStorage.Span(valOff, valLen),
        })
    }

    internal func entryAt(&self, idx: uint) -> (&string, &string) {
        let slot = self.slotAt(idx)
        (self.slotName(slot), self.slotValue(slot))
    }

    internal func kindAt(&self, idx: uint) -> HeaderKind {
        self.slotAt(idx).kind
    }

    /// Replaces any existing entries with `name` (case-insensitive) in place
    /// and inserts `(name, value)`.
    public func insert(&mut self, name: &string, value: &string) {
        let kind = HeaderKind.fromName(name)
        var replaced = false
        var i: uint = 0
        while i < self.len() {
            let matches = self.slotMatches(self.slotAt(i), kind, name)
            if matches {
                if !replaced {
                    let v = HeaderValueStorage.fromStr(value)
                    let ic = self.inlineCount as uint
                    if i < ic {
                        self.inline[i].value = v
                    } else {
                        self.overflow[i - ic].value = v
                    }
                    replaced = true
                    i += 1
                } else {
                    self.removeAt(i)
                }
            } else {
                i += 1
            }
        }
        if !replaced {
            let nameStorage = if kind != HeaderKind.Other {
                HeaderNameStorage.Known(kind)
            } else {
                HeaderNameStorage.Custom(SmallStr.fromStrLower(name))
            }
            self.pushSlot(HeaderSlot {
                kind,
                name: nameStorage,
                value: HeaderValueStorage.fromStr(value),
            })
        }
    }

    /// Appends `(name, value)` without removing existing entries with the same
    /// name (useful for `Set-Cookie` and multi-value headers).
    public func append(&mut self, name: &string, value: &string) {
        let kind = HeaderKind.fromName(name)
        let nameStorage = if kind != HeaderKind.Other {
            HeaderNameStorage.Known(kind)
        } else {
            HeaderNameStorage.Custom(SmallStr.fromStrLower(name))
        }
        self.pushSlot(HeaderSlot {
            kind,
            name: nameStorage,
            value: HeaderValueStorage.fromStr(value),
        })
    }

    /// Returns the first header value matching `name` (case-insensitive).
    public func get(&self, name: &string) -> Option<&string> {
        let kind = HeaderKind.fromName(name)
        let total = self.len()
        var i: uint = 0
        while i < total {
            let slot = self.slotAt(i)
            if self.slotMatches(slot, kind, name) {
                return Some(self.slotValue(slot))
            }
            i += 1
        }
        None
    }

    /// Returns all header values matching `name` (case-insensitive).
    public func getAll(&self, name: &string) -> Vec<&string> {
        let kind = HeaderKind.fromName(name)
        var out: Vec<&string> = Vec.new()
        let total = self.len()
        var i: uint = 0
        while i < total {
            let slot = self.slotAt(i)
            if self.slotMatches(slot, kind, name) {
                out.push(self.slotValue(slot))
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
        let kind = HeaderKind.fromName(name)
        var i: uint = 0
        while i < self.len() {
            if self.slotMatches(self.slotAt(i), kind, name) {
                self.removeAt(i)
            } else {
                i += 1
            }
        }
    }

    /// Returns all header fields in insertion order.
    public func entries(&self) -> Vec<HeaderField> {
        let total = self.len()
        var out: Vec<HeaderField> = Vec.withCapacity(total)
        var i: uint = 0
        while i < total {
            let (n, v) = self.entryAt(i)
            out.push(HeaderField { name: String.from(n), value: String.from(v) })
            i += 1
        }
        out
    }
}

implement PartialEq for HeaderMap {
    func eq(&self, other: &HeaderMap) -> bool {
        let total = self.len()
        if total != other.len() {
            return false
        }
        var i: uint = 0
        while i < total {
            let (n1, v1) = self.entryAt(i)
            let (n2, v2) = other.entryAt(i)
            if !eqIgnoreAsciiCase(n1, n2) || v1 != v2 {
                return false
            }
            i += 1
        }
        true
    }
}

implement Eq for HeaderMap {}

implement Debug for HeaderMap {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr("HeaderMap [")?;
        let total = self.len()
        var i: uint = 0
        while i < total {
            if i > 0 {
                f.writeStr(", ")?;
            }
            let (n, v) = self.entryAt(i)
            f.writeStr(n)?;
            f.writeStr(": ")?;
            f.writeStr(v)?;
            i += 1
        }
        f.writeStr("]")
    }
}
