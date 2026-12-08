//! Lightweight HTTP URL parsing and relative resolution with zero-alloc
//! `SmallStr` / `Bytes`-backed components.

package http

import { fromUtf8Unchecked } from "str"
import { Bytes } from "bytes"
import { Debug, Display, Formatter, Result as FmtResult } from "fmt"

/// A parsed HTTP/HTTPS URL (or origin-form request target on the server side).
@derive(Clone, PartialEq, Eq, Debug)
public struct Url {
    scheme: SmallStr
    host: SmallStr
    port: Option<uint16>
    path: SmallStr
    query: Option<SmallStr>
}

implement Url {
    /// Parses an absolute `http://` or `https://` URL.
    public func parse(raw: &string) -> HttpResult<Url> {
        let Some(sep) = raw.find("://") else {
            return Err(Error.fromString(ErrorKind.InvalidUrl, format("missing scheme in URL `{raw}`")))
        }
        let scheme = SmallStr.fromStrLower(raw.slice(0, sep))
        if scheme.asStr() != "http" && scheme.asStr() != "https" {
            return Err(Error.fromString(ErrorKind.UnsupportedScheme, format("unsupported URL scheme `{scheme}`")))
        }
        let rest = raw.slice(sep + 3, raw.len())
        // Strip fragment (`#...`) if present.
        let noFrag = match rest.find("#") {
            Some(i) => rest.slice(0, i)
            None => rest
        }
        // Split authority from path/query.
        let slash = noFrag.find("/")
        let qmark = noFrag.find("?")
        let authEnd = match (slash, qmark) {
            (Some(s), Some(q)) => if s < q { s } else { q }
            (Some(s), None) => s
            (None, Some(q)) => q
            (None, None) => noFrag.len()
        }
        let authority = noFrag.slice(0, authEnd)
        if authority.isEmpty() {
            return Err(Error.fromString(ErrorKind.InvalidUrl, format("empty host in URL `{raw}`")))
        }
        let (host, port) = parseAuthority(authority, raw)?
        let tail = noFrag.slice(authEnd, noFrag.len())
        let (path, query) = splitPathQuery(tail)
        Ok(Url { scheme, host, port, path, query })
    }

    /// Parses an origin-form request target such as `/items?limit=10` (used by
    /// the HTTP server).
    public func fromTarget(target: &string, hostHeader: Option<&string>) -> HttpResult<Url> {
        if target.startsWith("http://") || target.startsWith("https://") {
            return Url.parse(target)
        }
        if target.isEmpty() || (target.asBytes()[0] != 47 && target != "*") {
            return Err(Error.fromString(ErrorKind.InvalidHttp, format("invalid request target `{target}`")))
        }
        let (path, query) = splitPathQuery(target)
        let (host, port) = match hostHeader {
            Some(h) if !h.trim().isEmpty() => parseAuthority(h.trim(), h)?
            _ => (SmallStr.empty(), None)
        }
        Ok(Url {
            scheme: SmallStr.fromStr("http"),
            host,
            port,
            path,
            query,
        })
    }

    /// Zero-allocation server-side target parser operating directly on byte
    /// spans inside a validated `rawHead: Bytes` buffer.
    package func fromTargetBytes(
        rawHead: &Bytes,
        targetStart: uint,
        targetEnd: uint,
        hostSpan: Option<(uint, uint)>,
    ) -> HttpResult<Url> {
        let raw = rawHead.asSlice()
        let tLen = targetEnd - targetStart
        if tLen == 0 {
            return Err(Error.new(ErrorKind.InvalidHttp, "empty request target"))
        }
        // Absolute-form target (`http://...` or `https://...`).
        let first = raw[targetStart]
        if first != 47 {
            if tLen == 1 && first == 42 {
                // `*` (OPTIONS *)
            } else {
                let targetStr = unsafe { fromUtf8Unchecked(&raw[targetStart..targetEnd]) }
                if targetStr.startsWith("http://") || targetStr.startsWith("https://") {
                    return Url.parse(targetStr)
                }
                return Err(Error.fromString(ErrorKind.InvalidHttp, format("invalid request target `{targetStr}`")))
            }
        }

        // Split path and optional query inside targetStart..targetEnd.
        var qPos: Option<uint> = None
        var i = targetStart
        while i < targetEnd {
            if raw[i] == 63 { // '?'
                qPos = Some(i)
                break
            }
            i += 1
        }
        let (path, query) = match qPos {
            Some(q) => {
                let p = if q == targetStart {
                    SmallStr.fromStr("/")
                } else {
                    SmallStr.fromValidatedBytes(rawHead, targetStart, q)
                }
                (p, Some(SmallStr.fromValidatedBytes(rawHead, q + 1, targetEnd)))
            }
            None => (SmallStr.fromValidatedBytes(rawHead, targetStart, targetEnd), None)
        }

        // Parse optional Host header span into (host, port) with zero allocs.
        let (host, port) = match hostSpan {
            Some((hs, he)) if he > hs => {
                if raw[hs] == 91 { // '[' IPv6 literal
                    let hStr = unsafe { fromUtf8Unchecked(&raw[hs..he]) }
                    parseAuthority(hStr, hStr)?
                } else {
                    var colon: Option<uint> = None
                    var k = he
                    while k > hs {
                        k -= 1
                        if raw[k] == 58 { // ':'
                            colon = Some(k)
                            break
                        }
                    }
                    match colon {
                        Some(c) => {
                            if c == hs {
                                let hStr = unsafe { fromUtf8Unchecked(&raw[hs..he]) }
                                return Err(Error.fromString(ErrorKind.InvalidUrl, format("empty host in `{hStr}`")))
                            }
                            let p = parsePortBytes(&raw[(c + 1)..he])?
                            (SmallStr.fromValidatedBytes(rawHead, hs, c), Some(p))
                        }
                        None => (SmallStr.fromValidatedBytes(rawHead, hs, he), None)
                    }
                }
            }
            _ => (SmallStr.empty(), None)
        }

        Ok(Url {
            scheme: SmallStr.fromStr("http"),
            host,
            port,
            path,
            query,
        })
    }

    public func scheme(&self) -> &string { self.scheme.asStr() }
    public func host(&self) -> &string { self.host.asStr() }
    public func port(&self) -> Option<uint16> { self.port }
    public func path(&self) -> &string { self.path.asStr() }
    public func query(&self) -> Option<&string> {
        match &self.query {
            Some(q) => Some(q.asStr())
            None => None
        }
    }

    /// Effective TCP port (explicit port, or 80 for `http` / 443 for `https`).
    public func effectivePort(&self) -> uint16 {
        match self.port {
            Some(p) => p
            None => if self.scheme.asStr() == "https" { 443 } else { 80 }
        }
    }

    /// `host:port` suitable for `TcpStream.connect`.
    public func socketAddress(&self) -> string {
        let p = self.effectivePort()
        if self.host.asStr().contains(":") && !self.host.asStr().startsWith("[") {
            format("[{}]:{p}", self.host)
        } else {
            format("{}:{p}", self.host)
        }
    }

    /// Value for the HTTP `Host` header (omits default port).
    public func hostHeader(&self) -> string {
        let defaultPort: uint16 = if self.scheme.asStr() == "https" { 443 } else { 80 }
        let formattedHost = if self.host.asStr().contains(":") && !self.host.asStr().startsWith("[") {
            format("[{}]", self.host)
        } else {
            String.from(self.host.asStr())
        }
        match self.port {
            Some(p) if p != defaultPort => format("{formattedHost}:{p}")
            _ => formattedHost
        }
    }

    /// Origin-form request target (`/path` or `/path?query`).
    public func requestTarget(&self) -> string {
        match &self.query {
            Some(q) => format("{}?{q}", self.path)
            None => String.from(self.path.asStr())
        }
    }

    /// Resolves a redirect `Location` (absolute or relative) against this URL.
    public func resolve(&self, location: &string) -> HttpResult<Url> {
        let loc = location.trim()
        if loc.startsWith("http://") || loc.startsWith("https://") {
            return Url.parse(loc)
        }
        if let Some(rest) = loc.stripPrefix("//") {
            return Url.parse(format("{}://{rest}", self.scheme).asStr())
        }
        let noFrag = match loc.find("#") {
            Some(i) => loc.slice(0, i)
            None => loc
        }
        if noFrag.startsWith("/") {
            let (path, query) = splitPathQuery(noFrag)
            return Ok(Url {
                scheme: self.scheme.clone(),
                host: self.host.clone(),
                port: self.port,
                path,
                query,
            })
        }
        if let Some(q) = noFrag.stripPrefix("?") {
            return Ok(Url {
                scheme: self.scheme.clone(),
                host: self.host.clone(),
                port: self.port,
                path: self.path.clone(),
                query: Some(SmallStr.fromStr(q)),
            })
        }
        // Relative path: resolve against the directory of `self.path`.
        let baseDir = match self.path.asStr().rfind("/") {
            Some(i) => self.path.asStr().slice(0, i + 1)
            None => "/"
        }
        let combined = format("{baseDir}{noFrag}")
        let (path, query) = splitPathQuery(combined.asStr())
        Ok(Url {
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            path,
            query,
        })
    }
}

implement Display for Url {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        if self.host.isEmpty() {
            f.writeStr(self.requestTarget().asStr())
        } else {
            f.writeStr(format("{}://{}{}", self.scheme, self.hostHeader(), self.requestTarget()).asStr())
        }
    }
}

func parsePortBytes(b: &[uint8]) -> HttpResult<uint16> {
    if b.isEmpty() || b.len() > 5 {
        return Err(Error.new(ErrorKind.InvalidUrl, "invalid port in Host header"))
    }
    var val: uint32 = 0
    var i: uint = 0
    while i < b.len() {
        let d = b[i]
        if d < 48 || d > 57 {
            return Err(Error.new(ErrorKind.InvalidUrl, "invalid port in Host header"))
        }
        val = val * 10 + ((d - 48) as uint32)
        i += 1
    }
    if val > 65535 {
        return Err(Error.new(ErrorKind.InvalidUrl, "port out of range in Host header"))
    }
    Ok(val as uint16)
}

func splitPathQuery(tail: &string) -> (SmallStr, Option<SmallStr>) {
    if tail.isEmpty() {
        return (SmallStr.fromStr("/"), None)
    }
    match tail.find("?") {
        Some(i) => {
            let p = tail.slice(0, i)
            let path = if p.isEmpty() { SmallStr.fromStr("/") } else { SmallStr.fromStr(p) }
            let query = SmallStr.fromStr(tail.slice(i + 1, tail.len()))
            (path, Some(query))
        }
        None => (SmallStr.fromStr(tail), None)
    }
}

func parseAuthority(auth: &string, raw: &string) -> HttpResult<(SmallStr, Option<uint16>)> {
    if auth.startsWith("[") {
        let Some(endBracket) = auth.find("]") else {
            return Err(Error.fromString(ErrorKind.InvalidUrl, format("unclosed IPv6 literal in `{raw}`")))
        }
        let host = SmallStr.fromStr(auth.slice(1, endBracket))
        let rest = auth.slice(endBracket + 1, auth.len())
        if rest.isEmpty() {
            return Ok((host, None))
        }
        let Some(portStr) = rest.stripPrefix(":") else {
            return Err(Error.fromString(ErrorKind.InvalidUrl, format("invalid port in `{raw}`")))
        }
        match portStr.parse<uint16>() {
            Ok(p) => Ok((host, Some(p)))
            Err(_) => Err(Error.fromString(ErrorKind.InvalidUrl, format("invalid port `{portStr}` in `{raw}`")))
        }
    } else {
        match auth.rfind(":") {
            Some(colon) => {
                let host = SmallStr.fromStr(auth.slice(0, colon))
                let portStr = auth.slice(colon + 1, auth.len())
                if host.isEmpty() {
                    return Err(Error.fromString(ErrorKind.InvalidUrl, format("empty host in `{raw}`")))
                }
                match portStr.parse<uint16>() {
                    Ok(p) => Ok((host, Some(p)))
                    Err(_) => Err(Error.fromString(ErrorKind.InvalidUrl, format("invalid port `{portStr}` in `{raw}`")))
                }
            }
            None => Ok((SmallStr.fromStr(auth), None))
        }
    }
}
