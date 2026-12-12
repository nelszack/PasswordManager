package main

import (
	"io"
	"sync"
)

// Only opaque client ciphertext goes through these buffers. The admission limit
// still bounds concurrent storage transfers to 16; idle buffers can be reclaimed
// by the GC. A pointer avoids allocating a slice interface on every pool return.
var ciphertextBuffers = sync.Pool{New: func() any { return new([32 << 10]byte) }}

func copyCiphertext(dst io.Writer, src io.Reader) (int64, error) {
	buffer := ciphertextBuffers.Get().(*[32 << 10]byte)
	defer ciphertextBuffers.Put(buffer)
	return io.CopyBuffer(dst, src, buffer[:])
}
