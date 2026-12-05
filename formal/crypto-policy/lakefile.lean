import Lake
open Lake DSL

package vigilFuseCryptoPolicy where
  version := v!"0.1.0"

@[default_target]
lean_lib VigilFuseCryptoPolicy where
  roots := #[`Main]

lean_exe cryptoPolicy where
  root := `Main
