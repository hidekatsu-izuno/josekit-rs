import JosekitSpec.Compact

namespace JosekitSpec

open Lean

private def roundToEven (numerator denominator : Nat) : Nat :=
  let quotient := numerator / denominator
  let twiceRemainder := 2 * (numerator % denominator)
  if denominator < twiceRemainder ∨
      (denominator = twiceRemainder ∧ quotient % 2 = 1) then quotient + 1 else quotient

private theorem roundToEven_at_half (numerator denominator : Nat)
    (half : denominator = 2 * (numerator % denominator)) :
    roundToEven numerator denominator = numerator / denominator + (numerator / denominator) % 2 := by
  have notAbove : ¬ denominator < 2 * (numerator % denominator) := by omega
  by_cases odd : numerator / denominator % 2 = 1
  · unfold roundToEven
    dsimp only
    rw [ite_eq_left (Or.inr ⟨half, odd⟩), odd]
  · have even : numerator / denominator % 2 = 0 := by omega
    simp [roundToEven, notAbove, even]

/-- Convert IEEE 754 binary64 seconds to a Rust Duration, expressed in nanoseconds. -/
def binary64DurationNanos (bits : Nat) : Option Nat :=
  let magnitude := bits % 2 ^ 63
  let exponent := magnitude / 2 ^ 52
  if 2 ^ 64 ≤ bits ∨ (2 ^ 63 ≤ bits ∧ magnitude ≠ 0) ∨ 1023 + 64 ≤ exponent then none
  -- With an unbiased exponent below -31, the value is less than half a nanosecond.
  else if exponent < 1023 - 31 then some 0
  else
    let significand := 2 ^ 52 + magnitude % 2 ^ 52
    let scaled := significand * 1000000000
    if 1023 + 52 ≤ exponent then some (scaled * 2 ^ (exponent - (1023 + 52)))
    else some (roundToEven scaled (2 ^ (1023 + 52 - exponent)))

example : binary64DurationNanos 0x3F50000000000000 = some 976562 := by decide
example : binary64DurationNanos 0x3F68000000000000 = some 2929688 := by decide
example : binary64DurationNanos 0x3E19C511DC3A41DF = some 1 := by decide

/-- Observations of serde_json's Number accessors, before any time conversion. -/
structure NumericDateInput where
  integerSeconds : Option Nat
  floatBits : Option Nat
  deriving FromJson

def NumericDateInput.durationNanos (number : NumericDateInput) : Option Nat :=
  (number.integerSeconds.map (1000000000 * ·)).or (number.floatBits.bind binary64DurationNanos)

/-- Parameters for checked addition to the Unix epoch on the target. -/
structure DateTarget where
  maxNanos : Nat
  resolutionNanos : Nat

def DateTarget.checkedAdd (target : DateTarget) (nanos : Nat) : Option Int :=
  if nanos ≤ target.maxNanos then some ((nanos / target.resolutionNanos * target.resolutionNanos : Nat) : Int)
  else none

def readNumericDate (target : DateTarget) (number : Option NumericDateInput) : Option Int := do
  let number ← number
  let nanos ← number.durationNanos
  target.checkedAdd nanos

structure Claims where
  value : Json
  notBefore : Option Int
  expiresAt : Option Int
  issuedAt : Option Int
  audience : Option (List String)

/-- Read the JWT Claims Set after JSON parsing, including its registered claim types. -/
def Claims.read (target : DateTarget) (dateInput : String → Option NumericDateInput)
    (obj : Json) : Option Claims := do
  let _ ← obj.getObj?.toOption
  let text := fun v : Json => v.getStr?.toOption
  let _ ← optionalField obj "iss" text
  let _ ← optionalField obj "sub" text
  let _ ← optionalField obj "jti" text
  let date := fun (key : String) (value : Json) => do
    let _ ← value.getNum?.toOption
    readNumericDate target (dateInput key)
  return ⟨obj, ← optionalField obj "nbf" (date "nbf"), ← optionalField obj "exp" (date "exp"),
    ← optionalField obj "iat" (date "iat"), ← optionalField obj "aud" audienceList⟩

def decodeClaims (target : DateTarget) (dateInput : String → Option NumericDateInput)
    (bytes : ByteArray) : Option Claims :=
  jsonBytes bytes >>= Claims.read target dateInput

def decodeSignedJwt (target : DateTarget) (dateInput : String → Option NumericDateInput)
    (wire : String) (policy : VerificationPolicy)
    (verify : String → ByteArray → Bool) : Option Claims :=
  verifyJws wire policy true verify >>= decodeClaims target dateInput

def decodeEncryptedJwt (target : DateTarget) (dateInput : String → Option NumericDateInput)
    (wire : String) (policy : DecryptionPolicy)
    (openPacket : PreparedJwe → Option ByteArray) : Option Claims :=
  decryptJwe wire policy openPacket >>= decodeClaims target dateInput

structure TimePolicy where
  base : Int
  minIssued : Int
  maxIssued : Int
  deriving FromJson

/-- In the time model, bounds and normalized claim values are nanoseconds from the epoch. -/
structure ClaimTimes where
  notBefore : Option Int
  expiresAt : Option Int
  issuedAt : Option Int

def ClaimTimes.valid (times : ClaimTimes) (policy : TimePolicy) : Prop :=
  (∀ n ∈ times.notBefore, n ≤ policy.base) ∧
  (∀ e ∈ times.expiresAt, policy.base < e) ∧
  (∀ i ∈ times.issuedAt, policy.minIssued ≤ i ∧ i ≤ policy.maxIssued)

def ClaimTimes.accepts (times : ClaimTimes) (policy : TimePolicy) : Bool :=
  times.notBefore.all (fun n => n ≤ policy.base) &&
  times.expiresAt.all (fun e => policy.base < e) &&
  times.issuedAt.all (fun i => policy.minIssued ≤ i ∧ i ≤ policy.maxIssued)

theorem ClaimTimes.accepts_iff (times : ClaimTimes) (policy : TimePolicy) :
    times.accepts policy = true ↔ times.valid policy := by
  rcases times with ⟨nbf, exp, iat⟩
  cases nbf <;> cases exp <;> cases iat <;> simp [accepts, valid, Option.all, and_assoc]

theorem expiration_exclusive (times : ClaimTimes) (policy : TimePolicy)
    (h : times.expiresAt = some policy.base) : times.accepts policy = false := by
  have rejected : ¬ times.accepts policy = true := by
    intro accepted
    have valid := (times.accepts_iff policy).mp accepted
    have impossible := valid.2.1 policy.base (by simp [h])
    exact (Int.lt_irrefl _ impossible)
  simp_all

theorem boundaries_accepted (policy : TimePolicy) (issued : Int)
    (lower : policy.minIssued ≤ issued) (upper : issued ≤ policy.maxIssued) :
    (ClaimTimes.mk (some policy.base) (some (policy.base + 1))
      (some issued)).accepts policy = true := by
  rw [ClaimTimes.accepts_iff]
  simp [ClaimTimes.valid, lower, upper]
  omega

structure ClaimsPolicy extends TimePolicy where
  audience : Option String := none
  required : Json := Json.mkObj []
  deriving FromJson

def Claims.times (claims : Claims) : ClaimTimes :=
  ⟨claims.notBefore, claims.expiresAt, claims.issuedAt⟩

def Claims.accepts (claims : Claims) (policy : ClaimsPolicy) : Bool :=
  claims.times.accepts policy.toTimePolicy &&
    policy.audience.all (fun expected => claims.audience.all (·.contains expected)) &&
    (match policy.required.getObj? with
    | .ok fields => fields.toList.all fun (key, value) =>
      (claims.value.getObjVal? key).toOption == some value
    | .error _ => false)

private def MatchingClaims (actual : Json) (fields : List (String × Json)) : Prop :=
  ∀ claim ∈ fields, (actual.getObjVal? claim.1).toOption == some claim.2

private theorem matchingClaims_iff (actual : Json) (fields : List (String × Json)) :
    fields.all (fun claim => (actual.getObjVal? claim.1).toOption == some claim.2) = true ↔
      MatchingClaims actual fields := by
  simp [MatchingClaims]

def Claims.Valid (claims : Claims) (policy : ClaimsPolicy) : Prop :=
  claims.times.valid policy.toTimePolicy ∧
  (∀ expected ∈ policy.audience, ∀ audiences ∈ claims.audience, expected ∈ audiences) ∧
  match policy.required.getObj? with
  | .ok fields => MatchingClaims claims.value fields.toList
  | .error _ => False

theorem Claims.accepts_iff (claims : Claims) (policy : ClaimsPolicy) :
    claims.accepts policy = true ↔ claims.Valid policy := by
  have audience :
      policy.audience.all (fun expected => claims.audience.all (·.contains expected)) = true ↔
      ∀ expected ∈ policy.audience, ∀ audiences ∈ claims.audience, expected ∈ audiences := by
    cases policy.audience <;> cases claims.audience <;> simp [Option.all]
  simp only [accepts, Valid, Bool.and_eq_true, ClaimTimes.accepts_iff, audience, and_assoc]
  cases policy.required.getObj? with
  | ok fields => rw [matchingClaims_iff]
  | error _ => simp

theorem prepareJws_rejects_jwt_b64 {wire policy protectedHeader payload signature header}
    (parsed : Compact.parse wire = some (.jws protectedHeader payload signature))
    (decoded : Header.decode false protectedHeader = some header)
    (critical : "b64" ∈ header.crit) : prepareJws wire policy true = none := by
  simp [prepareJws, parsed, decoded, critical]

end JosekitSpec
