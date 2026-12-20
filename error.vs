// HTTP error types (`http.Error` and `http.ErrorKind`).

package http

import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import { Error as CoreError } from "error"
import { Error as IoError } from "io"
import tls from "tls"
import { ParseError as UrlParseError } from "url"

/// Categories of HTTP errors.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum ErrorKind {
    Io
    InvalidUrl
    UnsupportedScheme
    InvalidMethod
    InvalidStatus
    InvalidHeader
    InvalidHttp
    InvalidUtf8
    TooManyRedirects
    ConnectionClosed
    BodyTooLarge
    TimedOut
    /// The TLS handshake or connection failed; `tlsError` says why.
    Tls
}

/// An error returned by HTTP parsing, client requests, or server operations.
public struct Error {
    kind: ErrorKind
    message: string
    ioError: Option<IoError>
    tlsError: Option<tls.Error>
}

public type HttpResult<T> = Result<T, Error>

implement Error {
    public func new(kind: ErrorKind, message: &string) -> Error {
        Error { kind, message: String.from(message), ioError: None, tlsError: None }
    }

    public func fromString(kind: ErrorKind, message: string) -> Error {
        Error { kind, message, ioError: None, tlsError: None }
    }

    public func fromIo(err: IoError) -> Error {
        let msg = format("{err}")
        Error { kind: ErrorKind.Io, message: msg, ioError: Some(err), tlsError: None }
    }

    public func kind(&self) -> ErrorKind { self.kind }
    public func message(&self) -> &string { self.message.asStr() }
    public func ioError(&self) -> Option<&IoError> { self.ioError.asRef() }

    /// Wraps a TLS error.
    public func fromTls(err: tls.Error) -> Error {
        let msg = format("{err}")
        Error { kind: ErrorKind.Tls, message: msg, ioError: None, tlsError: Some(err) }
    }

    /// For `Tls` errors, the TLS error: `certificateError()` on it says why
    /// a certificate wasn't trusted.
    public func tlsError(&self) -> Option<&tls.Error> { self.tlsError.asRef() }
}

implement From<IoError> for Error {
    func from(err: IoError) -> Error { Error.fromIo(err) }
}

implement From<UrlParseError> for Error {
    func from(err: UrlParseError) -> Error { Error.fromString(ErrorKind.InvalidUrl, format("invalid URL: {err}")) }
}

implement From<tls.Error> for Error {
    func from(err: tls.Error) -> Error { Error.fromTls(err) }
}

implement Display for Error {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(self.message.asStr())?
    }
}

implement Debug for Error {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.debugStruct("Error")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()?
    }
}

implement CoreError for Error {}
