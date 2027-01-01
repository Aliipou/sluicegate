-- NON-GATING probe (refine-aeneas CI). Elaborated with `lake env lean`, never part of the proof. Its log tells the
-- next round the exact shapes/names the refinement proof has to use. Errors here are information, not failures.
import AuthgateKernel.Funs
import ChainBundle

open Aeneas Aeneas.Std Result authgate_kernel

#print tcb.dag.validate_chain
#print tcb.dag.find_parent
#print tcb.dag.find_parent_loop.body
#print tcb.dag.check_node
#print tcb.dag.validate_chain_loop
#print tcb.dag.validate_chain_loop.body
#print tcb.dag.Step
#print tcb.types.RIGHT_DELEGATE
#print tcb.dag.root_signature_ok
#check @Aeneas.Std.loop.spec_decr_nat
#check @Aeneas.Std.Usize.add_spec
#print tcb.dag.proof_at
#print tcb.dag.ChainError
#check @Aeneas.Std.alloc.vec.Vec.index_usize_spec
#check @Aeneas.Std.alloc.vec.Vec.index_slice_index
#check @Aeneas.Std.alloc.vec.Vec.len_val
#check @Aeneas.Std.Result.match.isOk
#check @Aeneas.Std.loop
#check @Aeneas.Std.loop.eq_1
#check @Aeneas.Std.loop.eq_def
#check fun (x : Std.U64) => x.bv
#check fun (x : Std.U64) => x.val
#check fun (a : Array Std.U8 32#usize) => a.val
#check fun (s : alloc.vec.Vec tcb.types.CapabilityProof) => s.val
#check @Aeneas.Std.bind_ok
#check @FreedomKernel.ChainBundle.chainOk
#check @FreedomKernel.ChainBundle.chainOk_eq_walk
