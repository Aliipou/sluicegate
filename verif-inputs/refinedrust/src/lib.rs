//! RefinedRust annotations. STATUS: WRITTEN FROM MEMORY OF THE ATTRIBUTE SYNTAX, NEVER RUN.
//! RefinedRust needs its own rustc-dev nightly frontend plus Rocq/Iris; annotations below are
//! a sketch of the intended spec, not checked syntax.
#![feature(register_tool)]
#![register_tool(rr)]

pub const MAX_CHAIN_DEPTH: usize = 16;

#[derive(Clone, Copy)]
pub struct Node { pub id: u32, pub resource: u32, pub rights: u64, pub epoch: u64,
                  pub is_root: bool, pub parent: u32, pub sig_ok: bool, pub binds_parent: bool }

// Spec sketch: result Ok(r) implies Z.land(leaf.rights, Z.lnot r) = 0.
#[rr::params("lr" : "Z")]
#[rr::args("lr")]
#[rr::returns("lr")]
pub fn id_rights(r: u64) -> u64 { r }

pub fn attenuates(child: u64, parent: u64) -> bool { child & !parent == 0 }
