package freedomkernel

// End-to-end test through the real C ABI (needs the Rust cdylib on the linker/loader path; see verify.go).
// Before this existed the cgo layer never linked: the header and Go called freedom_kernel_verify while the
// library exports authgate_kernel_verify.

import (
	"encoding/json"
	"testing"
)

func aliceBob() (EntityWire, EntityWire, ResourceWire) {
	alice := EntityWire{Name: "alice", Kind: "HUMAN"}
	bob := EntityWire{Name: "bob", Kind: "HUMAN"}
	file := ResourceWire{Name: "notes.txt", Rtype: "file"}
	return alice, bob, file
}

func TestVerifyThroughCABI(t *testing.T) {
	alice, bob, file := aliceBob()
	reg := OwnershipRegistryWire{
		Claims: []ClaimWire{{Holder: alice, Resource: file, CanRead: true, Confidence: 1.0}},
	}

	permit, err := Verify(reg, ActionWire{ActionID: "a1", Actor: alice, ResourcesRead: []ResourceWire{file}})
	if err != nil {
		t.Fatalf("Verify(owner read): %v", err)
	}
	if !permit.Permitted {
		t.Fatalf("owner read of own resource must be permitted, got %+v", permit)
	}

	deny, err := Verify(reg, ActionWire{ActionID: "a2", Actor: bob, ResourcesRead: []ResourceWire{file}})
	if err != nil {
		t.Fatalf("Verify(non-owner read): %v", err)
	}
	if deny.Permitted {
		t.Fatalf("a principal with no claim must be denied, got %+v", deny)
	}
}

// A claim omitting can_read/confidence must decode with the Rust serde defaults (true / 1.0), not Go zero values.
func TestClaimDefaultsMatchRust(t *testing.T) {
	var c ClaimWire
	in := `{"holder":{"name":"alice","kind":"HUMAN"},"resource":{"name":"f","rtype":"file"}}`
	if err := json.Unmarshal([]byte(in), &c); err != nil {
		t.Fatal(err)
	}
	if !c.CanRead || c.Confidence != 1.0 {
		t.Fatalf("defaults wrong: can_read=%v confidence=%v (Rust: true, 1.0)", c.CanRead, c.Confidence)
	}
	var explicit ClaimWire
	in2 := `{"holder":{"name":"a","kind":"HUMAN"},"resource":{"name":"f","rtype":"file"},"can_read":false,"confidence":0.25}`
	if err := json.Unmarshal([]byte(in2), &explicit); err != nil {
		t.Fatal(err)
	}
	if explicit.CanRead || explicit.Confidence != 0.25 {
		t.Fatalf("explicit values must be preserved: %+v", explicit)
	}
}

// trust_domain / delegation_depth / trust_domains must survive a decode + re-encode round trip.
func TestTrustDomainFieldsRoundTrip(t *testing.T) {
	in := `{"registry":{"claims":[{"holder":{"name":"a","kind":"HUMAN"},"resource":{"name":"f","rtype":"file","trust_domain":"d1"},"can_read":true,"can_write":false,"can_delegate":false,"confidence":1,"trust_domain":"d1","delegation_depth":2}],"machine_owners":[],"trust_domains":[{"id":"d1","principals":["a"],"cross_domain_grants":[{"from_domain":"d1","to_domain":"d2","allowed_operations":["read"]}]}]},"action":{"action_id":"x","actor":{"name":"a","kind":"HUMAN"},"trust_domain":"d2","delegation_depth":1}}`
	var v VerifyInput
	if err := json.Unmarshal([]byte(in), &v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]interface{}
	_ = json.Unmarshal([]byte(in), &a)
	_ = json.Unmarshal(out, &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("round trip lost or changed fields:\n in:  %s\n out: %s", ja, jb)
	}
}
