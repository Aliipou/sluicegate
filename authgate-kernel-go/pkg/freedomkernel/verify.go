// Package freedomkernel provides a Go client for the Freedom Kernel C ABI.
//
// Verification runs the v2 TCB CallGate inside the Rust library (D-20); the
// C symbol names match include/freedom_kernel.h (D-25).
//
// Usage (CGO — requires the compiled shared library):
//
//	resp, err := Verify(GateRequest{RootKey: rootHex, Now: uint64(time.Now().Unix()), Action: action})
//
// Build with:
//
//	CGO_CFLAGS="-I/path/to/sluicegate/authgate-kernel/include"
//	CGO_LDFLAGS="-L/path/to/sluicegate/authgate-kernel/target/release -lauthgate_kernel"
package freedomkernel

/*
#cgo CFLAGS: -I../../../authgate-kernel/include
#include "freedom_kernel.h"
#include <string.h>
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"unsafe"
)

// Verify sends one canonical action through the kernel's CallGate.
func Verify(req GateRequest) (*GateResponse, error) {
	inputJSON, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	inputC := C.CString(string(inputJSON))
	defer C.free(unsafe.Pointer(inputC))

	var outBuf [C.FREEDOM_KERNEL_MAX_OUTPUT]C.char
	rc := C.freedom_kernel_verify(inputC, C.size_t(len(inputJSON)), &outBuf[0], C.size_t(len(outBuf)))
	if rc < 0 {
		return nil, fmt.Errorf("C ABI error %d: %s", int(rc), C.GoString(&outBuf[0]))
	}

	var resp GateResponse
	if err := json.Unmarshal([]byte(C.GoString(&outBuf[0])), &resp); err != nil {
		return nil, fmt.Errorf("unmarshal result: %w", err)
	}
	return &resp, nil
}
