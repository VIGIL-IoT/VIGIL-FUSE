import Lean

open Lean

namespace VigilFuse.CryptoPolicy

inductive QuantumClass where
  | classicalPublicKey
  | standardizedPqc
  | hybridPqc
  | preStandardPqc
  | symmetricOrHash
  | unknown
  deriving DecidableEq, Repr

def quantumVulnerable : QuantumClass → Bool
  | .classicalPublicKey => true
  | .standardizedPqc => false
  | .hybridPqc => false
  | .preStandardPqc => false
  | .symmetricOrHash => false
  | .unknown => false

theorem classicalPublicKeyIsFlagged : quantumVulnerable .classicalPublicKey = true := rfl
theorem standardizedPqcIsNotClassifiedAsClassical : quantumVulnerable .standardizedPqc = false := rfl
theorem hybridPqcIsNotClassifiedAsClassical : quantumVulnerable .hybridPqc = false := rfl
theorem unknownIsNotPromotedToVulnerable : quantumVulnerable .unknown = false := rfl

inductive Scheme where
  | mlKem
  | mlDsa
  | slhDsa
  deriving DecidableEq, Repr

def securityCategory : Scheme → Nat → Option Nat
  | .mlKem, 512 => some 1
  | .mlKem, 768 => some 3
  | .mlKem, 1024 => some 5
  | .mlDsa, 44 => some 2
  | .mlDsa, 65 => some 3
  | .mlDsa, 87 => some 5
  | .slhDsa, 128 => some 1
  | .slhDsa, 192 => some 3
  | .slhDsa, 256 => some 5
  | _, _ => none

def isRecognizedParameterSet (scheme : Scheme) (parameter : Nat) : Bool :=
  (securityCategory scheme parameter).isSome

theorem mlKem512IsCategory1 : securityCategory .mlKem 512 = some 1 := rfl
theorem mlKem768IsCategory3 : securityCategory .mlKem 768 = some 3 := rfl
theorem mlKem1024IsCategory5 : securityCategory .mlKem 1024 = some 5 := rfl
theorem mlDsa44IsCategory2 : securityCategory .mlDsa 44 = some 2 := rfl
theorem mlDsa65IsCategory3 : securityCategory .mlDsa 65 = some 3 := rfl
theorem mlDsa87IsCategory5 : securityCategory .mlDsa 87 = some 5 := rfl
theorem slhDsa128IsCategory1 : securityCategory .slhDsa 128 = some 1 := rfl
theorem slhDsa192IsCategory3 : securityCategory .slhDsa 192 = some 3 := rfl
theorem slhDsa256IsCategory5 : securityCategory .slhDsa 256 = some 5 := rfl
theorem mlKem65IsNotRecognized : isRecognizedParameterSet .mlKem 65 = false := rfl
theorem mlDsa768IsNotRecognized : isRecognizedParameterSet .mlDsa 768 = false := rfl

def mlKemParameterSets : List Nat := [512, 768, 1024]
def mlDsaParameterSets : List Nat := [44, 65, 87]
def slhDsaParameterSets : List Nat := [128, 192, 256]

theorem everyListedMlKemSetHasCategory :
    mlKemParameterSets.all (fun parameter => isRecognizedParameterSet .mlKem parameter) = true := by
  decide

theorem everyListedMlDsaSetHasCategory :
    mlDsaParameterSets.all (fun parameter => isRecognizedParameterSet .mlDsa parameter) = true := by
  decide

theorem everyListedSlhDsaSetHasCategory :
    slhDsaParameterSets.all (fun parameter => isRecognizedParameterSet .slhDsa parameter) = true := by
  decide

structure Entry where
  name : String
  algorithmFamily : String
  quantumAssessment : String
  primitive : String
  parameterSetStatus : String := "not-applicable"
  nistQuantumSecurityCategory : String := ""
  deriving Repr

def policyEntries : List Entry := [
  ⟨"X25519MLKEM768", "hybrid-kem", "hybrid_classical_and_post_quantum", "combiner", "not-applicable", ""⟩,
  ⟨"SecP256r1MLKEM768", "hybrid-kem", "hybrid_classical_and_post_quantum", "combiner", "not-applicable", ""⟩,
  ⟨"SecP384r1MLKEM1024", "hybrid-kem", "hybrid_classical_and_post_quantum", "combiner", "not-applicable", ""⟩,
  ⟨"RSA", "rsa", "quantum_vulnerable_public_key", "pke", "not-applicable", ""⟩,
  ⟨"DH", "dh", "quantum_vulnerable_public_key", "key-agree", "not-applicable", ""⟩,
  ⟨"ECDH", "ecdh", "quantum_vulnerable_public_key", "key-agree", "not-applicable", ""⟩,
  ⟨"X25519", "ecdh", "quantum_vulnerable_public_key", "key-agree", "not-applicable", ""⟩,
  ⟨"X448", "ecdh", "quantum_vulnerable_public_key", "key-agree", "not-applicable", ""⟩,
  ⟨"ECDSA", "ecdsa", "quantum_vulnerable_public_key", "signature", "not-applicable", ""⟩,
  ⟨"EdDSA", "eddsa", "quantum_vulnerable_public_key", "signature", "not-applicable", ""⟩,
  ⟨"DSA", "dsa", "quantum_vulnerable_public_key", "signature", "not-applicable", ""⟩,
  ⟨"Kyber", "pre-standard-kem", "pre_standard_pqc_variant", "kem", "not-applicable", ""⟩,
  ⟨"ML-KEM-512", "ml-kem", "post_quantum_standardized", "kem", "recognized", "1"⟩,
  ⟨"ML-KEM-768", "ml-kem", "post_quantum_standardized", "kem", "recognized", "3"⟩,
  ⟨"ML-KEM-1024", "ml-kem", "post_quantum_standardized", "kem", "recognized", "5"⟩,
  ⟨"ML-DSA-44", "ml-dsa", "post_quantum_standardized", "signature", "recognized", "2"⟩,
  ⟨"ML-DSA-65", "ml-dsa", "post_quantum_standardized", "signature", "recognized", "3"⟩,
  ⟨"ML-DSA-87", "ml-dsa", "post_quantum_standardized", "signature", "recognized", "5"⟩,
  ⟨"SLH-DSA-SHA2-128s", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "1"⟩,
  ⟨"SLH-DSA-SHA2-128f", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "1"⟩,
  ⟨"SLH-DSA-SHA2-192s", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "3"⟩,
  ⟨"SLH-DSA-SHA2-192f", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "3"⟩,
  ⟨"SLH-DSA-SHA2-256s", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "5"⟩,
  ⟨"SLH-DSA-SHA2-256f", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "5"⟩,
  ⟨"SLH-DSA-SHAKE-128s", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "1"⟩,
  ⟨"SLH-DSA-SHAKE-128f", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "1"⟩,
  ⟨"SLH-DSA-SHAKE-192s", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "3"⟩,
  ⟨"SLH-DSA-SHAKE-192f", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "3"⟩,
  ⟨"SLH-DSA-SHAKE-256s", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "5"⟩,
  ⟨"SLH-DSA-SHAKE-256f", "slh-dsa", "post_quantum_standardized", "signature", "recognized", "5"⟩
]

def entryJson (entry : Entry) : Json := Json.mkObj [
  ("name", toJson entry.name),
  ("algorithm_family", toJson entry.algorithmFamily),
  ("quantum_assessment", toJson entry.quantumAssessment),
  ("primitive", toJson entry.primitive),
  ("parameter_set_status", toJson entry.parameterSetStatus),
  ("nist_quantum_security_category", toJson entry.nistQuantumSecurityCategory)
]

def catalogJson : Json := Json.mkObj [
  ("policy_version", toJson "vigil-crypto-policy-1.0.0"),
  ("formal_model", toJson "VigilFuse.CryptoPolicy"),
  ("entries", Json.arr (policyEntries.toArray.map entryJson))
]

#print axioms classicalPublicKeyIsFlagged
#print axioms mlKem768IsCategory3
#print axioms everyListedMlKemSetHasCategory
#print axioms everyListedMlDsaSetHasCategory
#print axioms everyListedSlhDsaSetHasCategory

end VigilFuse.CryptoPolicy

def main : IO Unit :=
  IO.println (Json.compress VigilFuse.CryptoPolicy.catalogJson)
