//! D-20 / D-25 structural guards on the shipped binding surface (PyO3, C ABI, wasm).
//! They read the binding sources, so they fail as soon as a binding goes back to the
//! legacy claims engine, an unsigned export reappears, or a C symbol drifts from the
//! header / Go binding.

const LIB: &str = include_str!("lib.rs");
const FFI: &str = include_str!("ffi.rs");
const WASM: &str = include_str!("wasm.rs");
const HEADER: &str = include_str!("../include/freedom_kernel.h");
const GO: &str = include_str!("../../authgate-kernel-go/pkg/freedomkernel/verify.go");

/// Source without `//` comment lines (doc comments may mention old names).
fn code(src: &str) -> String {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn bindings() -> [(&'static str, String); 3] {
    [("lib.rs", code(LIB)), ("ffi.rs", code(FFI)), ("wasm.rs", code(WASM))]
}

#[test]
fn d20_bindings_do_not_call_the_legacy_claims_engine() {
    for (name, src) in bindings() {
        assert!(!src.contains("engine::verify("), "{name} calls the legacy claims engine");
    }
}

#[test]
fn d20_every_binding_routes_through_the_gate() {
    for (name, src) in bindings() {
        assert!(src.contains("gate_wire::execute_json("), "{name} does not go through CallGate");
    }
}

#[test]
fn d25_wasm_has_no_unsigned_verify_export() {
    let src = code(WASM);
    assert!(!src.contains("verify_json_unsigned"));
    for line in src.lines().filter(|l| l.contains("pub fn ")) {
        assert!(!line.contains("unsigned"), "unsigned export: {line}");
    }
}

fn header_functions() -> Vec<String> {
    HEADER
        .lines()
        .filter_map(|l| l.strip_prefix("int32_t "))
        .filter_map(|rest| rest.split('(').next())
        .map(|n| n.trim().to_string())
        .collect()
}

#[test]
fn d25_c_abi_symbols_match_header_and_go_binding() {
    let declared = header_functions();
    assert!(declared.contains(&"freedom_kernel_verify".to_string()));
    for name in &declared {
        let sig = format!("pub unsafe extern \"C\" fn {name}(");
        assert!(FFI.contains(&sig), "header declares {name} but ffi.rs does not export it");
    }
    for line in FFI.lines().filter(|l| l.contains("extern \"C\" fn ")) {
        let name = line.split("fn ").nth(1).and_then(|r| r.split('(').next()).unwrap_or("").trim();
        assert!(declared.iter().any(|d| d == name), "ffi.rs exports {name}, missing from the header");
    }
    for part in GO.split("C.").skip(1) {
        let name: String = part.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if name.starts_with("freedom_kernel_") {
            assert!(declared.contains(&name), "Go calls {name}, which the header does not declare");
        }
    }
}
