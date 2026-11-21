// Differential test: Go port (authgate-kernel-go) vs the Rust kernel.
//
// What the Go port actually is: Go wire structs + a CGO call into the C ABI of the
// LEGACY v1 ownership-registry engine (engine.rs). It does NOT re-implement, or
// call, the v2 capability-proof TCB (src/tcb). So the v2 fixtures cannot be run
// against it; this test compares what the port does have:
//
//  1. result decoding   Rust VerificationResultWire JSON -> Go VerificationResult
//  2. request encoding  what a Go client SENDS (decode + re-encode through the Go
//     structs) vs the original request, judged by the REAL Rust engine::verify
//     (live, via `gen verify-v1`)
//  3. FFI contract      symbol / include path the CGO file expects vs what Rust exports
//  4. scope             Go sources contain no TCB logic
//
// Run (CGO off: the cgo file is excluded, no native library needed):
//
//	DT_GEN_BIN=D:/sg-target/debug/gen.exe CGO_ENABLED=0 go test -v ./...
//
// Known divergences are PINNED: tests pass while they are unchanged and fail if
// one disappears (fixed) or a new one appears.
package differential

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	fk "github.com/Aliipou/authgate-kernel-go/pkg/freedomkernel"
)

type v1Case struct {
	Name       string          `json:"name"`
	Input      json.RawMessage `json:"input"`
	RustResult json.RawMessage `json:"rust_result"`
}

func loadV1(t *testing.T) []v1Case {
	t.Helper()
	b, err := os.ReadFile("../fixtures/v1_fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []v1Case `json:"cases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) != 9 {
		t.Fatalf("expected 9 v1 cases, got %d", len(doc.Cases))
	}
	return doc.Cases
}

func rustVerify(t *testing.T, bin string, input []byte) fk.VerificationResult {
	t.Helper()
	cmd := exec.Command(bin, "verify-v1")
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gen verify-v1: %v", err)
	}
	var r fk.VerificationResult
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("decode %s: %v", out, err)
	}
	return r
}

// 1. Result decoding -------------------------------------------------------
func TestV1ResultDecode(t *testing.T) {
	for _, c := range loadV1(t) {
		var raw struct {
			Permitted  bool     `json:"permitted"`
			Violations []string `json:"violations"`
			Confidence float64  `json:"confidence"`
		}
		_ = json.Unmarshal(c.RustResult, &raw)
		var r fk.VerificationResult
		if err := json.Unmarshal(c.RustResult, &r); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if r.Permitted != raw.Permitted || len(r.Violations) != len(raw.Violations) || r.Confidence != raw.Confidence {
			t.Errorf("%s: Go decode differs from Rust result", c.Name)
		}
	}
}

// leaves collects non-default leaf paths of a JSON value.
func leaves(prefix string, v interface{}, out map[string]string) {
	switch x := v.(type) {
	case map[string]interface{}:
		for k, e := range x {
			leaves(prefix+"."+k, e, out)
		}
	case []interface{}:
		for i, e := range x {
			leaves(fmt.Sprintf("%s[%d]", prefix, i), e, out)
		}
	case bool:
		if x {
			out[prefix] = "true"
		}
	case string:
		if x != "" {
			out[prefix] = x
		}
	case float64:
		out[prefix] = "num"
	}
}

// 2. Request encoding ------------------------------------------------------
func TestV1GoRequestEncodingVsRust(t *testing.T) {
	bin := os.Getenv("DT_GEN_BIN")
	if bin == "" {
		t.Skip("set DT_GEN_BIN to the built rust-gen `gen` binary to run the live Rust oracle")
	}
	diverge := map[string]string{}
	for _, c := range loadV1(t) {
		var in fk.VerifyInput
		if err := json.Unmarshal(c.Input, &in); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		rt, _ := json.Marshal(in)

		var orig, back interface{}
		_ = json.Unmarshal(c.Input, &orig)
		_ = json.Unmarshal(rt, &back)
		lo, lb := map[string]string{}, map[string]string{}
		leaves("", orig, lo)
		leaves("", back, lb)
		var lost []string
		for p := range lo {
			if _, ok := lb[p]; !ok {
				lost = append(lost, p)
			}
		}
		sort.Strings(lost)
		if len(lost) > 0 {
			t.Logf("fields silently dropped by Go structs in %-28s %v", c.Name, lost)
		}

		rOrig := rustVerify(t, bin, c.Input)
		rBack := rustVerify(t, bin, rt)
		var stored fk.VerificationResult
		_ = json.Unmarshal(c.RustResult, &stored)
		if stored.Permitted != rOrig.Permitted {
			t.Errorf("%s: stored fixture oracle stale vs live Rust", c.Name)
		}
		if rOrig.Permitted != rBack.Permitted {
			if rOrig.Permitted {
				diverge[c.Name] = "permit->DENY (fail-closed)"
			} else {
				diverge[c.Name] = "deny->PERMIT (FAIL-OPEN)"
			}
		}
	}
	want := map[string]string{
		"cross_domain_read_denied": "deny->PERMIT (FAIL-OPEN)",
		"claim_defaults_omitted":   "permit->DENY (fail-closed)",
	}
	for n, d := range diverge {
		t.Logf("DIVERGENCE %-28s Rust(original request) vs Rust(Go re-encoded request): %s", n, d)
		if want[n] != d {
			t.Errorf("unexpected divergence %s: %s", n, d)
		}
	}
	for n, d := range want {
		if diverge[n] != d {
			t.Errorf("pinned divergence %s (%s) no longer observed: update README", n, d)
		}
	}
}

// 3. FFI contract ----------------------------------------------------------
func TestFFIContractDivergence(t *testing.T) {
	goSrc, err := os.ReadFile("../../../authgate-kernel-go/pkg/freedomkernel/verify.go")
	if err != nil {
		t.Fatal(err)
	}
	ffi, err := os.ReadFile("../../../authgate-kernel/src/ffi.rs")
	if err != nil {
		t.Fatal(err)
	}
	called := regexp.MustCompile(`C\.((?:freedom|authgate)_kernel_\w+)\(`).FindAllStringSubmatch(string(goSrc), -1)
	exported := map[string]bool{}
	for _, m := range regexp.MustCompile(`extern "C" fn (\w+)`).FindAllStringSubmatch(string(ffi), -1) {
		exported[m[1]] = true
	}
	if len(called) == 0 || len(exported) == 0 {
		t.Fatal("could not parse symbols")
	}
	missing := []string{}
	for _, m := range called {
		if !exported[m[1]] {
			missing = append(missing, m[1])
		}
	}
	t.Logf("Go calls (missing from Rust exports): %v ; Rust exports: %v", missing, exported)
	// PINNED DIVERGENCE: Go (and include/freedom_kernel.h) use freedom_kernel_verify;
	// Rust ffi.rs exports authgate_kernel_verify. The CGO build cannot link.
	if len(missing) != 1 || missing[0] != "freedom_kernel_verify" {
		t.Errorf("symbol-mismatch divergence changed: %v", missing)
	}
	// PINNED DIVERGENCE: #cgo CFLAGS include dir does not exist.
	m := regexp.MustCompile(`-I(\S+)`).FindStringSubmatch(string(goSrc))
	dir := filepath.Join("../../../authgate-kernel-go/pkg/freedomkernel", m[1])
	if _, err := os.Stat(dir); err == nil {
		t.Errorf("include dir %s now exists: pinned divergence fixed, update README", dir)
	}
}

// 4. Scope -----------------------------------------------------------------
func TestGoPortHasNoTCBLogic(t *testing.T) {
	files, _ := filepath.Glob("../../../authgate-kernel-go/pkg/freedomkernel/*.go")
	if len(files) == 0 {
		t.Fatal("no go sources found")
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		s := strings.ToLower(string(b))
		for _, kw := range []string{"ed25519", "capabilityproof", "min_epoch", "validate_chain", "binding_hash", "consent"} {
			if strings.Contains(s, kw) {
				t.Errorf("%s now mentions %q: Go grew TCB logic, add differential cases", f, kw)
			}
		}
	}
}
