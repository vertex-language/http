// The sans-I/O codec on its own: parses a request head from bytes, and
// encodes and decodes a chunked body. No sockets, no runtime.
//
//     vertex run ./examples/codec
package main

import "http"
import { parseRequestHead, encodeChunked, ChunkDecoder } from "http"
import { ByteBuffer } from "bytes"

func main() -> Result<(), http.Error> {
    let raw = "GET /items?limit=10 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n".asBytes()
    if let Some((head, consumed)) = parseRequestHead(raw)? {
        println("{} {} ({consumed} of {} bytes)", head.method, head.target, raw.len())
    }

    let parts = ["hello ".asBytes(), "chunked ".asBytes(), "world".asBytes()]
    var wire = encodeChunked(&parts)
    println("chunked: {:?}", string.fromUtf8Lossy(wire.asSlice()).intoOwned())

    var decoder = ChunkDecoder.new(1024 * 1024)
    var decoded = ByteBuffer.new()
    let done = decoder.decode(&mut wire, &mut decoded)?
    println("decoded: {:?} (complete: {done})", string.fromUtf8Lossy(decoded.asSlice()).intoOwned())
    Ok(())
}
