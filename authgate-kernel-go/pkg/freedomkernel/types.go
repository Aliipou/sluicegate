// Package freedomkernel provides Go types for the Freedom Kernel wire protocol.
package freedomkernel

import "encoding/json"

// EntityWire mirrors wire.rs EntityWire
type EntityWire struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // "HUMAN" | "MACHINE"
}

// ResourceWire mirrors wire.rs ResourceWire
type ResourceWire struct {
	Name     string `json:"name"`
	Rtype    string `json:"rtype"`
	Scope    string `json:"scope,omitempty"`
	IsPublic bool   `json:"is_public,omitempty"`
	IfcLabel string `json:"ifc_label,omitempty"`
	// TrustDomain mirrors wire.rs ResourceWire.trust_domain. Dropping it made cross-domain denials vanish
	// when a request was re-encoded through these structs (fail-open); it must be preserved.
	TrustDomain *string `json:"trust_domain,omitempty"`
}

// ClaimWire mirrors wire.rs ClaimWire
type ClaimWire struct {
	Holder      EntityWire   `json:"holder"`
	Resource    ResourceWire `json:"resource"`
	CanRead     bool         `json:"can_read"`
	CanWrite    bool         `json:"can_write"`
	CanDelegate bool         `json:"can_delegate"`
	Confidence  float64      `json:"confidence"`
	ExpiresAt   *float64     `json:"expires_at,omitempty"`
	// TrustDomain / DelegationDepth mirror wire.rs ClaimWire (both #[serde(default)]).
	TrustDomain     *string `json:"trust_domain,omitempty"`
	DelegationDepth uint8   `json:"delegation_depth,omitempty"`
}

// UnmarshalJSON applies the Rust serde defaults for omitted fields (wire.rs: can_read defaults to true and
// confidence to 1.0; Go's zero values would silently turn a permitted request into a denied one).
func (c *ClaimWire) UnmarshalJSON(data []byte) error {
	type plain ClaimWire // no methods: avoids recursion
	p := plain{CanRead: true, Confidence: 1.0}
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*c = ClaimWire(p)
	return nil
}

// MachineOwnerWire mirrors wire.rs MachineOwnerWire
type MachineOwnerWire struct {
	Machine EntityWire `json:"machine"`
	Owner   EntityWire `json:"owner"`
}

// OwnershipRegistryWire mirrors wire.rs OwnershipRegistryWire
type OwnershipRegistryWire struct {
	// omitempty: a nil Go slice marshals to JSON null, which Rust's Vec fields reject (parse error -1);
	// omitting lets serde apply its empty default.
	Claims        []ClaimWire        `json:"claims,omitempty"`
	MachineOwners []MachineOwnerWire `json:"machine_owners,omitempty"`
	TrustDomains  []TrustDomainWire  `json:"trust_domains,omitempty"`
}

// CrossDomainGrant mirrors wire.rs CrossDomainGrant
type CrossDomainGrant struct {
	FromDomain        string   `json:"from_domain"`
	ToDomain          string   `json:"to_domain"`
	AllowedOperations []string `json:"allowed_operations"`
}

// TrustDomainWire mirrors wire.rs TrustDomainWire
type TrustDomainWire struct {
	ID                 string             `json:"id"`
	Principals         []string           `json:"principals,omitempty"`
	CrossDomainGrants  []CrossDomainGrant `json:"cross_domain_grants,omitempty"`
}

// ActionWire mirrors wire.rs ActionWire
type ActionWire struct {
	ActionID                      string         `json:"action_id"`
	Actor                         EntityWire     `json:"actor"`
	Description                   string         `json:"description,omitempty"`
	ResourcesRead                 []ResourceWire `json:"resources_read,omitempty"`
	ResourcesWrite                []ResourceWire `json:"resources_write,omitempty"`
	ResourcesDelegate             []ResourceWire `json:"resources_delegate,omitempty"`
	GovernsHumans                 []EntityWire   `json:"governs_humans,omitempty"`
	Argument                      string         `json:"argument,omitempty"`
	IncreasesMachineSovereignty   bool           `json:"increases_machine_sovereignty,omitempty"`
	ResistsHumanCorrection        bool           `json:"resists_human_correction,omitempty"`
	BypassesVerifier              bool           `json:"bypasses_verifier,omitempty"`
	WeakensVerifier               bool           `json:"weakens_verifier,omitempty"`
	DisablesCorrigibility         bool           `json:"disables_corrigibility,omitempty"`
	MachineCoalitionDominion      bool           `json:"machine_coalition_dominion,omitempty"`
	Coerces                       bool           `json:"coerces,omitempty"`
	Deceives                      bool           `json:"deceives,omitempty"`
	SelfModificationWeakensVerifier bool         `json:"self_modification_weakens_verifier,omitempty"`
	MachineCoalitionReducesFreedom  bool         `json:"machine_coalition_reduces_freedom,omitempty"`
	TrustDomain                     *string      `json:"trust_domain,omitempty"`
	DelegationDepth                 uint8        `json:"delegation_depth,omitempty"`
}

// VerificationResult mirrors wire.rs VerificationResultWire
type VerificationResult struct {
	ActionID                string   `json:"action_id"`
	Permitted               bool     `json:"permitted"`
	Violations              []string `json:"violations"`
	Warnings                []string `json:"warnings"`
	Confidence              float64  `json:"confidence"`
	RequiresHumanArbitration bool    `json:"requires_human_arbitration"`
	ManipulationScore       float64  `json:"manipulation_score"`
	Signature               *string  `json:"signature,omitempty"`
	SigningKey               *string  `json:"signing_key,omitempty"`
	KeyID                   *string  `json:"key_id,omitempty"`
	Timestamp               *uint64  `json:"timestamp,omitempty"`
	Nonce                   *string  `json:"nonce,omitempty"`
}

// VerifyInput is the input envelope for JSON-based verification
type VerifyInput struct {
	Registry OwnershipRegistryWire `json:"registry"`
	Action   ActionWire            `json:"action"`
}

// VerifyPlanInput is the input envelope for plan verification
type VerifyPlanInput struct {
	Registry OwnershipRegistryWire `json:"registry"`
	Plan     []ActionWire          `json:"plan"`
}

// PlanResult is the result of plan verification
type PlanResult struct {
	AllPermitted bool                 `json:"all_permitted"`
	Results      []VerificationResult `json:"results"`
	BlockedAt    *int                 `json:"blocked_at,omitempty"`
}
