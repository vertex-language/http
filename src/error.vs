//! HTTP error types (`http.Error` and `http.ErrorKind`).

package http

import { Debug, Display, Formatter, Result as FmtResult } from "fmt"
import { Error as CoreError } from "error"
import { Error as IoError } from "io"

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
}

/// An error returned by HTTP parsing, client requests, or server operations.
public struct Error {
    kind: ErrorKind
    message: string
    ioError: Option<IoError>
}

public type HttpResult<T> = Result<T, Error>

implement Error {
    public func new(kind: ErrorKind, message: &string) -> Error {
        Error { kind, message: String.from(message), ioError: None }
    }

    public func fromString(kind: ErrorKind, message: string) -> Error {
        Error { kind, message, ioError: None }
    }

    public func fromIo(err: IoError) -> Error {
        let msg = format("{err}")
        Error { kind: ErrorKind.Io, message: msg, ioError: Some(err) }
    }

    public func kind(&self) -> ErrorKind { self.kind }
    public func message(&self) -> &string { self.message.asStr() }
    public func ioError(&self) -> Option<&IoError> { self.ioError.asRef() }
}

implement From<IoError> for Error {
    func from(err: IoError) -> Error { Error.fromIo(err) }
}

implement Display for Error {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(self.message.asStr())
    }
}

implement Debug for Error {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.debugStruct("Error")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()
    }
}

implement CoreError for Error {}
