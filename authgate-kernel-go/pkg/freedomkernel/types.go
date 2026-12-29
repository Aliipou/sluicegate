// Package freedomkernel provides Go types for the Freedom Kernel v2 gate wire protocol.
// They mirror authgate-kernel/src/gate_wire.rs. All byte fields are hex strings.
package freedomkernel

// ProofWire is one capability proof. ParentHash nil = root-issued.
type ProofWire struct {
	ProofHash    string  `json:"proof_hash"`
	SubjectID    string  `json:"subject_id"`
	ResourceHash string  `json:"resource_hash"`
	Rights       uint64  `json:"rights"`
	Expiry       uint64  `json:"expiry"`
	Epoch        uint64  `json:"epoch"`
	ParentHash   *string `json:"parent_hash"`
	Signature    string  `json:"signature"`
	IssuerPubkey string  `json:"issuer_pubkey"`
}

// RevocationWire is a root-signed revocation of one proof.
type RevocationWire struct {
	TargetProofHash string `json:"target_proof_hash"`
	RevokedAt       uint64 `json:"revoked_at"`
	Signature       string `json:"signature"`
}

// ConsentWire is a grantor-signed consent record.
type ConsentWire struct {
	Grantor       string `json:"grantor"`
	Grantee       string `json:"grantee"`
	ResourceHash  string `json:"resource_hash"`
	Rights        uint64 `json:"rights"`
	ExpiresAt     uint64 `json:"expires_at"`
	Revocable     bool   `json:"revocable"`
	Nonce         string `json:"nonce"`
	ConsentID     string `json:"consent_id"`
	Signature     string `json:"signature"`
	GrantorPubkey string `json:"grantor_pubkey"`
}

// ActionWire is the sealed canonical action (BindingHash = kernel's compute_hash).
type ActionWire struct {
	ActorID          string           `json:"actor_id"`
	ResourceHash     string           `json:"resource_hash"`
	RequiredRights   uint64           `json:"required_rights"`
	CapabilityProofs []ProofWire      `json:"capability_proofs"`
	RevocationProofs []RevocationWire `json:"revocation_proofs,omitempty"`
	Nonce            string           `json:"nonce"`
	Timestamp        uint64           `json:"timestamp"`
	MinEpoch         uint64           `json:"min_epoch"`
	RequiresConsent  bool             `json:"requires_consent"`
	ConsentProofs    []ConsentWire    `json:"consent_proofs,omitempty"`
	BindingHash      string           `json:"binding_hash"`
}

// GateRequest is the input envelope. Now is the caller's clock (Unix seconds).
type GateRequest struct {
	RootKey string     `json:"root_key"`
	Now     uint64     `json:"now"`
	Action  ActionWire `json:"action"`
}

// GateResponse is the signed decision.
type GateResponse struct {
	Permitted   bool    `json:"permitted"`
	Reason      *string `json:"reason"`
	BindingHash string  `json:"binding_hash"`
	Signature   string  `json:"signature"`
	SigningKey  string  `json:"signing_key"`
	KeyID       string  `json:"key_id"`
	Timestamp   uint64  `json:"timestamp"`
	Nonce       string  `json:"nonce"`
}
