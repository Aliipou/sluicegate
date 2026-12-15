import Lake
open Lake DSL

package «authgate-kernel» where
  name := "FreedomKernel"

lean_lib «FreedomKernel» where
  roots := #[`FreedomKernel, `OntologicalRoot, `OntologicalRootModel, `A0FiniteModel]
