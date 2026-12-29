"""Apply each mutant to a COPY of the real dag.rs and run Verus on the harness. A mutant is KILLED only if
Verus reports a verification failure (`N verified, K errors` with K > 0), not a compile error."""
import os, re, subprocess, sys, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
SRC = os.path.join(REPO, "authgate-kernel", "src", "tcb", "dag.rs")
OUT = os.environ.get("MUT_OUT", os.path.join(HERE, "mut"))
# env: VERUS, RUSTC (see run.sh). Each mutant gets its own crate root that mounts the mutated COPY of dag.rs.
MUTANTS = [
    ("no-expiry", "if current.expiry <= now {", "if false && current.expiry <= now {"),
    ("no-delegate-right", "if (parent.rights & RIGHT_DELEGATE) == 0 {", "if false && (parent.rights & RIGHT_DELEGATE) == 0 {"),
    ("weaken-subset", "if (current.rights & !parent.rights) != 0 {", "if (current.rights & !parent.rights & !1u64) != 0 {"),
    ("no-attenuation", "if (current.rights & !parent.rights) != 0 {", "if false && (current.rights & !parent.rights) != 0 {"),
    ("no-epoch", "if current.epoch < min_epoch {", "if false && current.epoch < min_epoch {"),
    ("no-resource", "if current.resource_hash != parent.resource_hash {", "if false && current.resource_hash != parent.resource_hash {"),
    ("no-binding", "if issuer_key_id(current) != parent.subject_id {", "if false && issuer_key_id(current) != parent.subject_id {"),
    ("depth-off-by-one", "if depth > MAX_CHAIN_DEPTH {", "if depth > MAX_CHAIN_DEPTH + 1 {"),
    ("no-content-hash", "if p.proof_hash == *parent_hash && content_hash_matches(p) {", "if p.proof_hash == *parent_hash {"),
    ("no_leaf_check", "if !content_hash_matches(leaf) {", "if false && !content_hash_matches(leaf) {"),
    ("expiry-boundary", "if current.expiry <= now {", "if current.expiry < now {"),
    ("proof-at-first", "    &all_proofs[i]\n", "    &all_proofs[0]\n"),  # D3: the one indexing site
    # engine::verify (status/VERUS_ENGINE.md); the 4th field names the mutated file
    ("e-wrong-reason", "return Decision::Deny { reason: \"capability has expired\" };",
     "return Decision::Deny { reason: \"capability epoch predates minimum required epoch\" };", "engine.rs"),
    ("e-no-binding", "if !action.verify_binding() {", "if false && !action.verify_binding() {", "engine.rs"),
    ("e-no-actor-filter", "if cap.subject_id == action.actor_id {", "if true {", "engine.rs"),
    ("e-no-resource", "if cap.resource_hash != action.resource_hash {", "if false && cap.resource_hash != action.resource_hash {", "engine.rs"),
    ("e-no-expiry", "if cap.expiry <= now {", "if false && cap.expiry <= now {", "engine.rs"),
    ("e-expiry-boundary", "if cap.expiry <= now {", "if cap.expiry < now {", "engine.rs"),
    ("e-no-epoch", "if cap.epoch < min_epoch {", "if false && cap.epoch < min_epoch {", "engine.rs"),
    ("e-no-chain", "if let Err(reason) = validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now) {",
     "if let Err(reason) = (if false { validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now) } else { Ok(()) }) {", "engine.rs"),
    ("e-chain-epoch-0", "validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now)",
     "validate_chain(cap, &action.capability_proofs, root_key, 0, now)", "engine.rs"),
    ("e-no-rights", "if (cap.rights & action.required_rights) != action.required_rights {",
     "if false && (cap.rights & action.required_rights) != action.required_rights {", "engine.rs"),
    ("e-weaken-rights", "if (cap.rights & action.required_rights) != action.required_rights {",
     "if (cap.rights & action.required_rights & !1u64) != (action.required_rights & !1u64) {", "engine.rs"),
    ("e-no-actor-cap", "if !found_actor_cap {", "if false && !found_actor_cap {", "engine.rs"),
    ("e-no-revocation", "if any_cap_revoked(", "if false && any_cap_revoked(", "engine.rs"),
    ("e-revocation-unsigned", "if verify_revocation_sig(&revs[k], root_key) && targets_a_cap(", "if targets_a_cap(", "engine.rs"),
    ("e-revocation-stored-hash", "if content_hash(&caps[j]) == rev.target_proof_hash {", "if caps[j].proof_hash == rev.target_proof_hash {", "engine.rs"),
    ("e-no-consent", "if action.requires_consent && !has_valid_consent(", "if false && action.requires_consent && !has_valid_consent(", "engine.rs"),
    ("e-consent-unchecked", "if verify_consent(c, action.actor_id, action.resource_hash, action.required_rights, now).is_ok()", "if true", "engine.rs"),
    ("e-consent-revocation-ignored", "            && !consent_revoked(c, revs, root_key)\n", "", "engine.rs"),
    ("e-consent-nonrevocable-revoked", "if !c.revocable {", "if false && !c.revocable {", "engine.rs"),
    ("e-consent-revocation-unsigned", "if revs[k].target_proof_hash == c.consent_id && verify_revocation_sig(&revs[k], root_key) {",
     "if revs[k].target_proof_hash == c.consent_id {", "engine.rs"),
    # consent::verify_consent (status/VERUS_ENGINE.md)
    ("c-no-grantor", "if c.grantor != expected_grantor {", "if false && c.grantor != expected_grantor {", "consent.rs"),
    ("c-no-grantee", "if c.grantee != actor_id {", "if false && c.grantee != actor_id {", "consent.rs"),
    ("c-no-resource", "if c.resource_hash != resource_hash {", "if false && c.resource_hash != resource_hash {", "consent.rs"),
    ("c-no-rights", "if (c.rights & required_rights) != required_rights {", "if false && (c.rights & required_rights) != required_rights {", "consent.rs"),
    ("c-weaken-rights", "if (c.rights & required_rights) != required_rights {", "if (c.rights & required_rights & !1u64) != (required_rights & !1u64) {", "consent.rs"),
    ("c-no-expiry", "if c.expires_at != 0 && c.expires_at <= now {", "if false && c.expires_at != 0 && c.expires_at <= now {", "consent.rs"),
    ("c-zero-expiry-expires", "if c.expires_at != 0 && c.expires_at <= now {", "if c.expires_at <= now {", "consent.rs"),
    ("c-expiry-boundary", "if c.expires_at != 0 && c.expires_at <= now {", "if c.expires_at != 0 && c.expires_at < now {", "consent.rs"),
    ("c-no-consent-id", "if c.consent_id != c.compute_consent_id() {", "if false && c.consent_id != c.compute_consent_id() {", "consent.rs"),
    ("c-no-signature", "if !consent_signature_ok(c) {", "if false && !consent_signature_ok(c) {", "consent.rs"),
    # protocol v2 (owner decision D2): version gate and v1 revocations
    ("e-no-action-version", "if action.version != PROTOCOL_VERSION ||", "if false && action.version != PROTOCOL_VERSION ||", "engine.rs"),
    ("e-no-cap-version", "        if caps[j].version != PROTOCOL_VERSION || caps[j].sig_alg != SIG_ALG_ED25519 {", "        if false && caps[j].version != PROTOCOL_VERSION || caps[j].sig_alg != SIG_ALG_ED25519 {", "engine.rs"),
    ("e-no-cap-alg", "        if caps[j].version != PROTOCOL_VERSION || caps[j].sig_alg != SIG_ALG_ED25519 {", "        if caps[j].version != PROTOCOL_VERSION {", "engine.rs"),
    ("e-no-consent-version", "        if cs[j].version != PROTOCOL_VERSION || cs[j].sig_alg != SIG_ALG_ED25519 {", "        if false && cs[j].version != PROTOCOL_VERSION || cs[j].sig_alg != SIG_ALG_ED25519 {", "engine.rs"),
    ("e-no-consent-alg", "        if cs[j].version != PROTOCOL_VERSION || cs[j].sig_alg != SIG_ALG_ED25519 {", "        if cs[j].version != PROTOCOL_VERSION {", "engine.rs"),
    # D-29 consent trust anchor
    ("e-consent-no-anchor", "            && consent_grantor_authorised(c, action, root_key, min_epoch, now)\n", "", "engine.rs"),
    ("e-consent-self-grant", "    if c.grantor == action.actor_id {", "    if false && c.grantor == action.actor_id {", "engine.rs"),
    ("e-consent-no-grant-right", "            && (g.rights & RIGHT_CONSENT_GRANT) != 0\n", "", "engine.rs"),
    ("e-consent-more-than-held", "            && (g.rights & c.rights) == c.rights\n", "", "engine.rs"),
    ("e-consent-no-chain", "            && validate_chain(g, &action.capability_proofs, root_key, min_epoch, now).is_ok()\n", "", "engine.rs"),
    ("e-rev-other-alg-honoured", "    if rev.version != PROTOCOL_VERSION || rev.sig_alg != SIG_ALG_ED25519 {", "    if rev.version != PROTOCOL_VERSION {", "engine.rs"),
    ("e-v1-revocation-honoured", "    if rev.version != PROTOCOL_VERSION || rev.sig_alg != SIG_ALG_ED25519 {\n        return false;\n    }\n    revocation_signature_ok", "    revocation_signature_ok", "engine.rs"),
]
TCB = os.path.dirname(SRC)
MOUNTED = ["dag.rs", "dag_spec.rs", "chain_error.rs", "engine.rs", "engine_spec.rs", "consent.rs"]  # copied per mutant; types.rs, call_gate.rs mounted in place
names = sys.argv[1:] or [m[0] for m in MUTANTS]
env = dict(os.environ)
ok = True
for mut in MUTANTS:
    name, frm, to = mut[:3]
    target = mut[3] if len(mut) > 3 else "dag.rs"
    if name not in names: continue
    src = open(os.path.join(TCB, target), encoding="utf-8").read()
    assert src.count(frm) == 1, (name, src.count(frm))
    d = os.path.join(OUT, name); os.makedirs(d, exist_ok=True)
    for f in MOUNTED:
        shutil.copy(os.path.join(TCB, f), d)
    open(os.path.join(d, target), "w", encoding="utf-8", newline="\n").write(src.replace(frm, to))
    lib = open(os.path.join(HERE, "lib.rs"), encoding="utf-8").read()
    for f in ["dag.rs", "engine.rs", "consent.rs"]:
        lib = lib.replace('#[path = "../../../authgate-kernel/src/tcb/%s"]' % f, '#[path = "%s"]' % os.path.join(d, f).replace("\\", "/"))
    for f in ["types.rs", "call_gate.rs"]:
        lib = lib.replace('#[path = "../../../authgate-kernel/src/tcb/%s"]' % f, '#[path = "%s"]' % os.path.join(TCB, f).replace("\\", "/"))
    assert lib.count(d.replace("\\", "/")) == 3 and "../../../" not in lib, "mutant root does not mount the mutated copies"
    open(os.path.join(d, "lib.rs"), "w", encoding="utf-8", newline="\n").write(lib)
    cmd = [os.environ.get("BASH_EXE") or shutil.which("bash") or "bash", os.path.join(HERE, "run.sh"), os.path.join(d, "lib.rs")]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    out = p.stdout + p.stderr
    open(os.path.join(d, "verus.log"), "w", encoding="utf-8").write(out)
    m = re.search(r"verification results:: (\d+) verified, (\d+) errors", out)
    errs = [l.strip() for l in out.splitlines() if l.startswith("error")][:3]
    if m and int(m.group(2)) > 0 and p.returncode != 0:
        print(f"KILLED   {name:30s} exit={p.returncode} '{m.group(0)}' first: {errs[0] if errs else ''}")
    else:
        ok = False
        print(f"SURVIVED/INVALID {name} exit={p.returncode} summary={m.group(0) if m else None} {errs}")
sys.exit(0 if ok else 1)
