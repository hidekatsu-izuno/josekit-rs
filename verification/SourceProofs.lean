import Extracted
import JosekitSpec.Jwt
import JosekitSpec.JsonRoundTrip

namespace JosekitSpec.Source

open JwkIndex (State)

theorem jwk_new : jwkNew = State.empty := rfl

theorem jwk_get (state : State) (kid : String) : jwkGet state kid = state.get kid := rfl

theorem jwk_push (state : State) (entry : JwkIndex.Entry) :
    jwkPush state entry = state.push entry := by
  unfold jwkPush appendToEntries appendToBucket JwkIndex.State.push
  dsimp only
  apply congrArg (JwkIndex.State.mk (state.entries ++ [entry]))
  funext kid
  by_cases matchKid : entry.key.kid = some kid <;> simp [JwkIndex.matchesKid, matchKid]

private theorem find_eq_index {α : Type} (values : List α) (p : α → Bool) :
    values.find? p = (values.findIdx? p).bind (fun i => values[i]?) := by
  induction values with
  | nil => rfl
  | cons head tail ih =>
    by_cases matchHead : p head
    · simp [List.findIdx?_cons, matchHead]
    · cases found : tail.findIdx? p <;>
        simp [List.findIdx?_cons, matchHead, found, ih]

theorem jwk_remove (state : State) (key : Jwk) :
    jwkRemove state key = state.remove key := by
  unfold jwkRemove JwkIndex.State.remove
  rw [find_eq_index, List.eraseP_eq_eraseIdx]
  change (match state.entries.findIdx? (fun entry => entry.key == key) with
    | none => state
    | some i => retainOtherEntries (eraseEntry state i) state.entries[i]?) =
    (match (state.entries.findIdx? (fun entry => entry.key == key)).bind
        (fun i => state.entries[i]?) with
      | none => state
      | some removed =>
        ⟨(match state.entries.findIdx? (fun entry => entry.key == key) with
            | none => state.entries
            | some i => state.entries.eraseIdx i),
          fun kid => if removed.key.kid == some kid then
            (state.buckets kid).filter (fun entry => entry.id != removed.id)
          else state.buckets kid⟩)
  cases found : state.entries.findIdx? (fun entry => entry.key == key) with
  | none => rfl
  | some index =>
    have inBounds := (List.findIdx?_eq_some_iff_findIdx_eq.mp found).1
    simp only [Option.bind_some, getElem?_pos state.entries index inBounds,
      retainOtherEntries, eraseEntry]

private theorem jwk_load_keys (state : State) (nextId : Nat) (keys : List Jwk) :
    (jwkLoad state nextId keys).keys = state.keys ++ keys := by
  induction keys generalizing state nextId with
  | nil => simp [jwkLoad]
  | cons key keys ih =>
    simp [jwkLoad, ih, jwk_push, State.push_refines, KeySet.push]

private theorem jwk_load_reaches (state : State) (nextId : Nat) (keys : List Jwk)
    (reachable : JwkIndex.Reachable state) (prior : ∀ e ∈ state.entries, e.id < nextId) :
    JwkIndex.Reachable (jwkLoad state nextId keys) := by
  induction keys generalizing state nextId with
  | nil => exact reachable
  | cons key keys ih =>
    let entry : JwkIndex.Entry := ⟨nextId, key⟩
    have fresh : state.Fresh entry := fun e hm => Nat.ne_of_lt (prior e hm)
    simp only [jwkLoad, jwk_push]
    apply ih _ _ (.push reachable entry fresh)
    intro e hm
    change e ∈ state.entries ++ [entry] at hm
    rcases List.mem_append.mp hm with old | added
    · exact Nat.lt_succ_of_lt (prior e old)
    · have same := List.mem_singleton.mp added
      subst e
      exact Nat.lt_succ_self nextId

private theorem jwk_read_map_key_value (validate : Lean.Json → Bool) {value : Lean.Json} {key : Jwk}
    (parsed : jwkReadMapKey validate value = some key) : key.value = value := by
  by_cases valid : validate value = true <;>
    cases obj : value.getObj?.toOption <;>
    cases kid : optionalField value "kid" (fun f => f.getStr?.toOption) <;>
    simp_all [jwkReadMapKey, Bind.bind, Pure.pure] <;> cases parsed <;> rfl

private theorem jwk_read_map_values (validate : Lean.Json → Bool) {raw : List Lean.Json}
    {keys : List Jwk} (parsed : raw.mapM (jwkReadMapKey validate) = some keys) :
    keys.map Jwk.value = raw := by
  induction raw generalizing keys with
  | nil => simp_all
  | cons value rest ih =>
    cases head : jwkReadMapKey validate value with
    | none => simp [List.mapM_cons, head, Bind.bind, Option.bind] at parsed
    | some key =>
      cases tail : rest.mapM (jwkReadMapKey validate) with
      | none => simp [List.mapM_cons, head, tail, Bind.bind, Option.bind] at parsed
      | some others =>
        have merged : key :: others = keys := by
          simpa [List.mapM_cons, head, tail, Bind.bind, Option.bind, Pure.pure] using parsed
        subst keys
        simp [jwk_read_map_key_value validate head, ih tail]

theorem jwk_from_map (value : Lean.Json) (validate : Lean.Json → Bool) {state : State}
    {raw : List Lean.Json} (loaded : jwkFromMap value validate = some (state, raw)) :
    JwkIndex.Reachable state ∧ state.keys.map Jwk.value = raw := by
  cases input : jwkMapValues value with
  | none => simp [jwkFromMap, input, Bind.bind, Option.bind] at loaded
  | some values =>
    cases parsed : values.toList.mapM (jwkReadMapKey validate) with
    | none => simp [jwkFromMap, input, parsed, Bind.bind, Option.bind] at loaded
    | some keys =>
      have equal : (jwkLoad jwkNew 0 keys, values.toList) = (state, raw) := by
        simpa only [jwkFromMap, input, parsed, Bind.bind, Option.bind, Pure.pure,
          Option.some.injEq] using loaded
      rcases Prod.mk.inj equal with ⟨rfl, rfl⟩
      constructor
      · apply jwk_load_reaches jwkNew 0 keys
        · rw [jwk_new]
          exact .empty
        · simp [jwkNew]
      · rw [jwk_load_keys]
        simpa [jwkNew, State.keys] using jwk_read_map_values validate parsed

inductive SourceReachable : State → Prop where
  | new : SourceReachable jwkNew
  | fromMap {value : Lean.Json} {validate : Lean.Json → Bool} {state : State}
      {raw : List Lean.Json} (loaded : jwkFromMap value validate = some (state, raw)) :
      SourceReachable state
  | push {state : State} (prior : SourceReachable state) (entry : JwkIndex.Entry)
      (fresh : state.Fresh entry) : SourceReachable (jwkPush state entry)
  | remove {state : State} (prior : SourceReachable state) (key : Jwk) :
      SourceReachable (jwkRemove state key)

theorem source_reachable_refines {state : State} (h : SourceReachable state) :
    JwkIndex.Reachable state := by
  induction h with
  | new => rw [jwk_new]; exact .empty
  | fromMap loaded => exact (jwk_from_map _ _ loaded).1
  | push _ entry fresh ih => rw [jwk_push]; exact .push ih entry fresh
  | remove _ key ih => rw [jwk_remove]; exact .remove ih key

theorem jwk_index_after_source_operations {state : State}
    (h : SourceReachable state) (kid : String) : state.Valid ∧ jwkGet state kid = state.keys.get kid :=
  let valid := (source_reachable_refines h).valid
  ⟨valid, jwk_get state kid ▸ JwkIndex.State.get_refines valid kid⟩

theorem jws_tail (header payload signature : ByteArray) (encoded : Bool)
    (decode : ByteArray → Option ByteArray) (verify : ByteArray → ByteArray → Bool) :
    (jwsTail header payload signature encoded decode verify).outcome =
      CompactFlow.jwsBytes header payload signature encoded decode verify := by
  unfold jwsTail CompactFlow.jwsBytes
  cases sig : decode signature with
  | none => rfl
  | some bytes =>
    cases verified : verify (CompactFlow.jwsInputBytes header payload) bytes <;>
      cases encoded <;> cases decoded : decode payload <;>
      simp [verified, Bind.bind, Trace.bind, liftOption, event, Trace.outcome]

theorem jws_tail_refines_text (header payload signature : String) (encoded : Bool)
    (decode : ByteArray → Option ByteArray) (verify : ByteArray → ByteArray → Bool)
    (decodeSig : decode signature.toUTF8 = base64url signature)
    (decodePayload : encoded = true → decode payload.toUTF8 = base64url payload) :
    (jwsTail header.toUTF8 payload.toUTF8 signature.toUTF8 encoded decode verify).result =
      (CompactFlow.jws header payload signature encoded (fun msg => verify msg.toUTF8)).payload := by
  have trace := congrArg CompactFlow.Outcome.payload
    (jws_tail header.toUTF8 payload.toUTF8 signature.toUTF8 encoded decode verify)
  rw [show (jwsTail header.toUTF8 payload.toUTF8 signature.toUTF8 encoded decode verify).result =
    (jwsTail header.toUTF8 payload.toUTF8 signature.toUTF8 encoded decode verify).outcome.payload
    from rfl, trace]
  unfold CompactFlow.jwsBytes CompactFlow.jws
  rw [decodeSig]
  simp only [CompactFlow.jwsInputBytes_text]
  cases encoded with
  | false => cases base64url signature <;> rfl
  | true =>
    rw [decodePayload rfl]
    cases base64url signature <;> rfl

theorem jwe_tail (header encrypted iv ciphertext tag : String) (keySize : Nat)
    (unwrap : Option ByteArray → Option ByteArray)
    (authenticate : ByteArray → Option ByteArray → ByteArray → String → Option ByteArray →
      Option ByteArray)
    (decompress : Option (ByteArray → Option ByteArray)) :
    (jweTail header encrypted iv ciphertext tag keySize unwrap authenticate decompress).outcome =
      CompactFlow.jwe header encrypted iv ciphertext tag keySize unwrap authenticate decompress := by
  unfold jweTail CompactFlow.jwe
  cases parsed : PreparedJwe.read header encrypted iv ciphertext tag with
  | none => rfl
  | some packet =>
    cases key : unwrap (CompactFlow.optionalSegment packet.encryptedKey) with
    | none => simp [key, Bind.bind, Trace.bind, liftOption, event, Trace.outcome]
    | some cek =>
      by_cases size : cek.size = keySize
      · cases auth : authenticate cek (CompactFlow.optionalSegment packet.iv) packet.ciphertext
          packet.aad (CompactFlow.optionalSegment packet.tag) <;>
          cases decompress <;> simp [key, size, auth, Bind.bind, Pure.pure,
            Trace.bind, Trace.pure, liftOption, event, Trace.outcome]
        split <;> simp_all
      · simp [key, size, Bind.bind, Trace.bind, liftOption, event, Trace.outcome]

theorem gcm_guards (iv : Option ByteArray) (tag : ByteArray) :
    (gcmGuards iv tag).isSome = true ↔
      tag.size = 16 ∧ ∃ bytes, iv = some bytes ∧ bytes.size = 12 := by
  cases iv with
  | none =>
    have emptySize : ByteArray.empty.size = 0 := rfl
    simp [gcmGuards, emptySize]
  | some bytes =>
    by_cases validTag : tag.size = 16 <;> by_cases validIv : bytes.size = 12 <;>
      simp [gcmGuards, validTag, validIv]

theorem jwt_header_guard (critical : Option (List String)) :
    jwtHeaderGuard critical = true ↔ "b64" ∉ critical.getD [] := by
  cases critical <;> simp [jwtHeaderGuard, Option.any]

theorem numeric_date_iff (number : Option (Option Nat × Option Nat))
    (checkedAdd : Nat → Option α) (value : α) :
    numericDate number checkedAdd = some value ↔
      ∃ wholeSeconds floatDuration nanos, number = some (wholeSeconds, floatDuration) ∧
        (wholeSeconds.map (1000000000 * ·)).or floatDuration = some nanos ∧
          checkedAdd nanos = some value := by
  change (number.bind fun (wholeSeconds, floatDuration) =>
    ((wholeSeconds.map (1000000000 * ·)).or floatDuration).bind checkedAdd) = some value ↔ _
  simp only [Option.bind_eq_some_iff]
  constructor
  · rintro ⟨⟨wholeSeconds, floatDuration⟩, found, nanos, duration, added⟩
    exact ⟨wholeSeconds, floatDuration, nanos, found, duration, added⟩
  · rintro ⟨wholeSeconds, floatDuration, nanos, found, duration, added⟩
    exact ⟨(wholeSeconds, floatDuration), found, nanos, duration, added⟩

theorem numeric_date_integer_refines (maxDateNanos seconds : Nat) (floatDuration : Option Nat) :
    numericDate (some (some seconds, floatDuration))
        (fun nanos => if nanos ≤ maxDateNanos then some (nanos : Int) else none) =
      readNumericDate maxDateNanos (.num (Lean.JsonNumber.fromNat seconds)) := by
  have rounded : numericDateNanos (Lean.JsonNumber.fromNat seconds) =
      ((1000000000 * seconds : Nat) : Int) := by
    simp only [numericDateNanos, Lean.JsonNumber.fromNat, Int.natCast_mul] <;> rfl
  change (if 1000000000 * seconds ≤ maxDateNanos then
      some ((1000000000 * seconds : Nat) : Int) else none) = (if
        0 ≤ (seconds : Int) ∧ numericDateNanos (Lean.JsonNumber.fromNat seconds) ≤ (maxDateNanos : Int)
        then some (numericDateNanos (Lean.JsonNumber.fromNat seconds)) else none)
  simp only [rounded, Int.natCast_nonneg, true_and, Int.ofNat_le]

theorem json_jwe_ciphertext_refines (field : Option (Option String))
    (decode : String → Option ByteArray) :
    jsonJweCiphertext field decode = field.join.bind decode := by
  cases field with
  | none => rfl
  | some value => cases value <;> rfl

theorem json_jwe_ciphertext_empty :
    jsonJweCiphertext (some (some "")) base64url = some ByteArray.empty := rfl

theorem json_jwe_ciphertext_from_object (value : Lean.Json) :
    jsonJweCiphertext ((value.getObjVal? "ciphertext").toOption.map (·.getStr?.toOption))
      base64url = (jsonCiphertext value).bind base64url := by
  rw [json_jwe_ciphertext_refines]
  unfold jsonCiphertext
  cases (value.getObjVal? "ciphertext").toOption <;> rfl

theorem json_jwe_writes_empty_ciphertext (encode : ByteArray → String)
    (empty : encode ByteArray.empty = "") :
    jsonJweCiphertextMember ByteArray.empty encode = .str "" := by
  simp [jsonJweCiphertextMember, empty]

theorem json_jwe_external_aad_refines (aad : Option ByteArray) (encode : ByteArray → String) :
    jsonJweExternalAad aad encode = externalAadMember aad encode := by
  cases aad with
  | none => rfl
  | some bytes => by_cases empty : bytes = ByteArray.empty <;>
      simp [jsonJweExternalAad, externalAadMember, Option.filter, empty]

theorem json_jwe_authentication_input_refines (protectedHeader encodedAad : Option String) :
    jsonJweAuthenticationInput protectedHeader encodedAad = jsonAad protectedHeader encodedAad := by
  cases protectedHeader <;> cases encodedAad <;> rfl

theorem json_jwe_empty_aad_omitted (protectedHeader : Option String)
    (bytes : ByteArray) (encode : ByteArray → String) (empty : bytes.size = 0) :
    let encoded := jsonJweExternalAad (some bytes) encode
    jsonJweAadMember encoded = none ∧
      jsonJweAuthenticationInput protectedHeader encoded = protectedHeader.getD "" := by
  rw [json_jwe_external_aad_refines]
  rw [ByteArray.size_eq_zero_iff] at empty
  subst bytes
  cases protectedHeader <;> simp [externalAadMember, jsonJweAadMember,
    jsonJweAuthenticationInput]

theorem json_jwe_nonempty_aad (protectedHeader : Option String)
    (bytes : ByteArray) (encode : ByteArray → String) (nonempty : bytes.size ≠ 0) :
    let encoded := jsonJweExternalAad (some bytes) encode
    jsonJweAadMember encoded = some (.str (encode bytes)) ∧
      jsonJweAuthenticationInput protectedHeader encoded =
        protectedHeader.getD "" ++ ("." ++ encode bytes) := by
  simp only [json_jwe_external_aad_refines, json_jwe_authentication_input_refines]
  have nonemptyBytes : bytes ≠ ByteArray.empty :=
    fun equality => nonempty (ByteArray.size_eq_zero_iff.mpr equality)
  simp [externalAadMember, nonemptyBytes, jsonJweAadMember, jsonAad_external]

/-- The float branch for whole seconds is confined to the exact integer mantissa range. -/
theorem date_setter_whole_seconds (seconds : Nat) (preferInteger : Bool) :
    dateIntegerEncoding seconds 0 preferInteger = some seconds ∨
      (dateIntegerEncoding seconds 0 preferInteger = none ∧ seconds * 10 ≤ 2 ^ 53) := by
  by_cases bound : seconds ≤ (2 ^ 53 : Nat) / 10
  · cases preferInteger <;>
      simp [dateIntegerEncoding, Nat.not_lt_of_ge bound, (Nat.le_div_iff_mul_le (by decide)).mp bound]
  · have above : (2 ^ 53 : Nat) / 10 < seconds := Nat.lt_of_not_ge bound
    simp [dateIntegerEncoding, above]

theorem date_setter_large_integer_round_trip (maxDateNanos seconds : Nat) (preferInteger : Bool)
    (large : (2 ^ 53 : Nat) / 10 < seconds) :
    (dateIntegerEncoding seconds 0 preferInteger).bind (fun written =>
      numericDate (some (some written, none))
        (fun nanos => if nanos ≤ maxDateNanos then some (nanos : Int) else none)) =
      readNumericDate maxDateNanos (.num (Lean.JsonNumber.fromNat seconds)) := by
  rw [show dateIntegerEncoding seconds 0 preferInteger = some seconds by
    simp [dateIntegerEncoding, large]]
  exact numeric_date_integer_refines maxDateNanos seconds none

theorem compression_equality (left right : String) :
    compressionEq left right = true ↔ left = right := by
  simp [compressionEq]

theorem encryption_equality (left right : String × Nat × Nat) :
    encryptionEq left right = true ↔ left = right := by
  simp [encryptionEq, Prod.ext_iff, and_assoc]

theorem jwe_context_equality (left right : JweConfig) :
    jweContextEq left right = true ↔ left = right := by
  simp [jweContextEq, Prod.ext_iff, and_assoc]

theorem jwt_context_equality (left right : List String × JweConfig) :
    jwtContextEq left right = true ↔ left = right := by
  simp [jwtContextEq, jwe_context_equality, Prod.ext_iff]

theorem jws_algorithm_equality (left right : String) :
    jwsAlgorithmEq left right = true ↔ left = right := by simp [jwsAlgorithmEq]

theorem jwe_algorithm_equality (left right : String) :
    jweAlgorithmEq left right = true ↔ left = right := by simp [jweAlgorithmEq]

theorem key_pair_equality (left right : PublicKeyIdentity) :
    keyPairEq left right = true ↔ left = right := by
  simp [keyPairEq, Prod.ext_iff, and_assoc]

private theorem isSome_unless (reject : Bool) (result : Option α) :
    (if reject then none else result).isSome = (!reject && result.isSome) := by
  cases reject <;> rfl

private theorem jwt_required_claims
    (equal : Lean.Json → Lean.Json → Bool) (claim : String → Option Lean.Json)
    (agrees : ∀ expected actual, equal expected actual = (actual == expected))
    (fields : List (String × Lean.Json)) :
    (jwtCheckRequired equal claim fields).isSome =
      fields.all (fun (key, expected) => claim key == some expected) := by
  induction fields with
  | nil => rfl
  | cons field fields ih =>
    rcases field with ⟨name, expected⟩
    cases hit : claim name with
    | none => simp [jwtCheckRequired, hit]
    | some actual => cases eq : equal expected actual <;>
        simp [jwtCheckRequired, hit, eq, ← agrees expected actual, ih]

theorem jwt_validator_refines (claims : Claims) (policy : ClaimsPolicy)
    (fields : List (String × Lean.Json))
    (required : (policy.required.getObj?).toOption.map (·.toList) = some fields)
    (equal : Lean.Json → Lean.Json → Bool)
    (agrees : ∀ expected actual, equal expected actual = (actual == expected)) :
    (jwtValidateClaims policy.toTimePolicy
      (fun name => some (if name = "nbf" then claims.notBefore
        else if name = "exp" then claims.expiresAt else claims.issuedAt))
      policy.audience claims.audience equal fields (fun key => (claims.value.getObjVal? key).toOption)
    ).isSome = claims.accepts policy := by
  have nbf : (!claims.notBefore.any (fun t => t > policy.base)) =
      claims.notBefore.all (fun t => t ≤ policy.base) := by
    cases claims.notBefore <;> simp [Option.any, Option.all, ← decide_not, Int.not_lt]
  have exp : (!claims.expiresAt.any (fun t => t ≤ policy.base)) =
      claims.expiresAt.all (fun t => policy.base < t) := by
    cases claims.expiresAt <;> simp [Option.any, Option.all, ← decide_not, Int.not_le]
  have iat : (!claims.issuedAt.any (fun t => t < policy.minIssued || t > policy.maxIssued)) =
      claims.issuedAt.all (fun t => policy.minIssued ≤ t ∧ t ≤ policy.maxIssued) := by
    cases claims.issuedAt <;>
      simp [Option.any, Option.all, Bool.not_or, ← decide_not, Int.not_lt]
  have aud : (!policy.audience.any (fun expected =>
        claims.audience.any (fun actual => !actual.contains expected))) =
      policy.audience.all (fun expected => claims.audience.all (·.contains expected)) := by
    cases policy.audience <;> cases claims.audience <;> simp [Option.any, Option.all]
  cases obj : policy.required.getObj? with
  | error => simp [obj, Except.toOption] at required
  | ok values =>
    have same : values.toList = fields := by simpa [obj, Except.toOption] using required
    subst fields
    simp only [jwtValidateClaims, ite_true, ite_eq_right (show "exp" ≠ "nbf" by decide),
      ite_eq_right (show "iat" ≠ "nbf" by decide), ite_eq_right (show "iat" ≠ "exp" by decide),
      Bind.bind, Option.bind, isSome_unless, nbf, exp, iat, aud, jwt_required_claims equal _ agrees,
      Claims.accepts, ClaimTimes.accepts, Claims.times, obj, Bool.and_assoc]

theorem compact_jws_writer (header payload : ByteArray) (b64 : Bool)
    (encode : ByteArray → String) (sign : ByteArray → Option ByteArray) :
    let output := jwsCompactWriter header payload b64 encode sign
    match jwsCompactPayload payload b64 encode with
    | none => output.calls = [] ∧ output.result = none
    | some segment =>
      let toSign := (encode header ++ "." ++ segment).toUTF8
      output.calls = [toSign] ∧
        output.result = (sign toSign).map (fun signature =>
          (Compact.jws (encode header) segment (encode signature)).render) := by
  cases segment : jwsCompactPayload payload b64 encode with
  | none => simp [jwsCompactWriter, segment, Bind.bind, Trace.bind, liftOption]
  | some segmentValue =>
    cases call : sign (encode header ++ "." ++ segmentValue).toUTF8 <;>
      simp at call <;>
      simp [jwsCompactWriter, segment, call, Bind.bind, Trace.bind, Pure.pure, Trace.pure,
        liftOption, event, Compact.render_jws]

theorem compact_jwe_writer (header : String) (encryptedKey iv : Option ByteArray)
    (key content : ByteArray) (encode : ByteArray → String)
    (encrypt : CompactFlow.JweWriteCall → Option (ByteArray × Option ByteArray)) :
    let call : CompactFlow.JweWriteCall := ⟨key, iv, content, header.toUTF8⟩
    let output := jweCompactWriter header encryptedKey iv key content encode encrypt
    let seg := fun bytes : Option ByteArray => (bytes.map encode).getD ""
    output.calls = [call] ∧ output.result = (encrypt call).map (fun (ciphertext, tag) =>
      (Compact.jwe header (seg encryptedKey) (seg iv) (encode ciphertext) (seg tag)).render) := by
  cases encrypted : encrypt ⟨key, iv, content, header.toUTF8⟩ with
  | none =>
    simp at encrypted
    simp [jweCompactWriter, encrypted, Bind.bind, Trace.bind, event]
  | some output =>
    cases output
    simp at encrypted
    simp [jweCompactWriter, encrypted, Bind.bind, Trace.bind, Pure.pure, Trace.pure, event,
      Compact.render_jwe]

theorem compact_jws_encoded_round_trip (header payload signature : ByteArray)
    (encode : ByteArray → String) (decode : ByteArray → Option ByteArray)
    (sign : ByteArray → Option ByteArray) (verify : ByteArray → ByteArray → Bool)
    (noDots : ∀ bytes, '.' ∉ (encode bytes).toList)
    (decodeEncode : ∀ bytes, decode (encode bytes).toUTF8 = some bytes)
    (signs : sign (encode header ++ "." ++ encode payload).toUTF8 = some signature)
    (verifies : verify (encode header ++ "." ++ encode payload).toUTF8 signature = true) :
    let token := Compact.jws (encode header) (encode payload) (encode signature)
    (jwsCompactWriter header payload true encode sign).result = some token.render ∧
      Compact.parse token.render = some token ∧
      (jwsTail (encode header).toUTF8 (encode payload).toUTF8 (encode signature).toUTF8
        true decode verify).result = some payload := by
  refine ⟨?_, ?_, ?_⟩
  · have writer := compact_jws_writer header payload true encode sign
    simp only [jwsCompactPayload, ite_true, signs, Option.map_some] at writer
    exact writer.2
  · apply Compact.parse_render
    intro part found
    change part ∈ [encode header, encode payload, encode signature] at found
    simp only [List.mem_cons, List.not_mem_nil, or_false] at found
    rcases found with rfl | rfl | rfl <;> apply noDots
  · change (jwsTail _ _ _ true decode verify).outcome.payload = some payload
    rw [jws_tail]
    simp only [CompactFlow.jwsBytes, decodeEncode, CompactFlow.jwsInputBytes_text, verifies,
      ite_true]

theorem compact_jwe_round_trip (header : String) (encryptedKey iv tag : Option ByteArray)
    (key content ciphertext : ByteArray) (encode : ByteArray → String)
    (encrypt : CompactFlow.JweWriteCall → Option (ByteArray × Option ByteArray))
    (unwrap : Option ByteArray → Option ByteArray)
    (authenticate : ByteArray → Option ByteArray → ByteArray → String → Option ByteArray →
      Option ByteArray)
    (headerHasNoDots : '.' ∉ header.toList)
    (noDots : ∀ bytes, '.' ∉ (encode bytes).toList)
    (decodeEncode : ∀ bytes, base64url (encode bytes) = some bytes)
    (encrypts : encrypt ⟨key, iv, content, header.toUTF8⟩ = some (ciphertext, tag))
    (unwraps : unwrap (CompactFlow.optionalSegment (encryptedKey.getD ByteArray.empty)) = some key)
    (authenticates : authenticate key (CompactFlow.optionalSegment (iv.getD ByteArray.empty))
      ciphertext header (CompactFlow.optionalSegment (tag.getD ByteArray.empty)) = some content) :
    let segment := fun bytes : Option ByteArray => (bytes.map encode).getD ""
    let token := Compact.jwe header (segment encryptedKey) (segment iv) (encode ciphertext) (segment tag)
    (jweCompactWriter header encryptedKey iv key content encode encrypt).result = some token.render ∧
      Compact.parse token.render = some token ∧
      (jweTail header (segment encryptedKey) (segment iv) (encode ciphertext) (segment tag)
        key.size unwrap authenticate none).result = some content := by
  let segment (bytes : Option ByteArray) := (bytes.map encode).getD ""
  have optionalNoDots (bytes : Option ByteArray) : '.' ∉ (segment bytes).toList := by
    cases bytes
    · simp [segment]
    · exact noDots _
  have decodeOptional (bytes : Option ByteArray) :
      base64url (segment bytes) = some (bytes.getD ByteArray.empty) := by
    cases bytes
    · rfl
    · exact decodeEncode _
  refine ⟨?_, ?_, ?_⟩
  · have writer := (compact_jwe_writer header encryptedKey iv key content encode encrypt).2
    rw [encrypts] at writer
    exact writer
  · apply Compact.parse_render
    intro part found
    change part ∈ [header, segment encryptedKey, segment iv, encode ciphertext, segment tag] at found
    simp only [List.mem_cons, List.not_mem_nil, or_false] at found
    rcases found with rfl | rfl | rfl | rfl | rfl
    · exact headerHasNoDots
    · exact optionalNoDots _
    · exact optionalNoDots _
    · exact noDots _
    · exact optionalNoDots _
  · change (jweTail header (segment encryptedKey) (segment iv) (encode ciphertext) (segment tag)
      key.size unwrap authenticate none).outcome.payload = some content
    rw [jwe_tail]
    simp [CompactFlow.jwe, PreparedJwe.read, decodeOptional, decodeEncode, unwraps, authenticates]


open JsonRoundTrip

abbrev JsonSigner := String × Option Lean.Json
abbrev JsonRecipient := Option Lean.Json × Option ByteArray

def jsonJwsPayload (encode : ByteArray → String) (payload : ByteArray) (raw : Bool) : Option String :=
  if raw then String.fromUTF8? payload else some (encode payload)

private theorem json_jws_payload_round_trip (encode : ByteArray → String)
    (decode : String → Option ByteArray) (payload : ByteArray) (raw : Bool) (transmitted : String)
    (encodeThenDecode : ∀ bytes, decode (encode bytes) = some bytes)
    (encoded : jsonJwsPayload encode payload raw = some transmitted) :
    (if raw then some transmitted.toUTF8 else decode transmitted) = some payload := by
  cases raw
  · have same : encode payload = transmitted := by simpa [jsonJwsPayload] using encoded
    subst transmitted
    simpa using encodeThenDecode payload
  · have utf8 : String.fromUTF8? payload = some transmitted := by
      simpa [jsonJwsPayload] using encoded
    by_cases valid : payload.IsValidUTF8
    · have same : String.fromUTF8 payload valid = transmitted := by
        simpa [String.fromUTF8?, valid] using utf8
      subst transmitted
      rfl
    · simp [String.fromUTF8?, valid] at utf8

def writeJsonJws (encode : ByteArray → String) (payload : ByteArray) (raw : Bool)
    (layout : Layout JsonSigner) (sign : JsonSigner → ByteArray → Option ByteArray) :
    Option Lean.Json := do
  let transmitted ← jsonJwsPayload encode payload raw
  let signed ← layout.mapM fun signer => jsonJwsSign encode transmitted (sign signer) signer.1 signer.2
  return jwsWire transmitted signed

def openJsonJws (decode : String → Option ByteArray) (wire : Lean.Json)
    (select : JwsMember → Option (Option Bool))
    (verify : JwsMember → ByteArray → ByteArray → Bool) : Option ByteArray := do
  let (transmitted, members) ← readJwsWire wire
  let (candidate, raw) ← selectJws select members
  jsonJwsVerify decode transmitted candidate raw (verify candidate)

theorem json_jws_round_trip (encode : ByteArray → String) (decode : String → Option ByteArray)
    (payload : ByteArray) (raw : Bool) (layout : Layout JsonSigner)
    (sign : JsonSigner → ByteArray → Option ByteArray) (signature : JsonSigner → ByteArray)
    (select : JwsMember → Option (Option Bool))
    (verify : JwsMember → ByteArray → ByteArray → Bool)
    (transmitted : String)
    (encodedPayload : jsonJwsPayload encode payload raw = some transmitted)
    (decodeEncode : ∀ bytes, decode (encode bytes) = some bytes)
    (signed : ∀ signer ∈ layout.candidates,
      sign signer (jwsSigningInput signer.1 transmitted) = some (signature signer))
    (chosen : JsonSigner)
    (selected : selectJws select
      (layout.map (fun signer => ⟨signer.1, signer.2, encode (signature signer)⟩)).candidates =
      some (⟨chosen.1, chosen.2, encode (signature chosen)⟩, raw))
    (verified : verify ⟨chosen.1, chosen.2, encode (signature chosen)⟩
      (jwsSigningInput chosen.1 transmitted) (signature chosen) = true) :
    (writeJsonJws encode payload raw layout sign).bind
      (fun document => openJsonJws decode document select verify) = some payload := by
  have decodedPayload := json_jws_payload_round_trip encode decode payload raw transmitted
    decodeEncode encodedPayload
  have signedLayout := Layout.mapM_eq_map layout
    (fun signer => jsonJwsSign encode transmitted (sign signer) signer.1 signer.2)
    (fun signer => ⟨signer.1, signer.2, encode (signature signer)⟩) (by
      intro signer existsSigner
      have signedHere := signed signer existsSigner
      unfold jwsSigningInput at signedHere
      rw [jsonJwsSign, signedHere]
      rfl)
  unfold jwsSigningInput at verified
  unfold writeJsonJws openJsonJws
  simp only [encodedPayload, Bind.bind, Option.bind, signedLayout, Pure.pure, read_write_jws,
    selected, jsonJwsVerify, decodeEncode, verified, ite_true, decodedPayload]

def jsonJweRecipientFields (encode : ByteArray → String) (recipient : JsonRecipient) : JweMember :=
  ⟨recipient.1, encodeOptional encode recipient.2⟩

def writeJsonJwe (encode : ByteArray → String) (header : Option String)
    (unprotected : Option Lean.Json) (aad iv : Option ByteArray)
    (key content : ByteArray) (layout : Layout JsonRecipient)
    (encrypt : ByteArray → Option ByteArray → ByteArray → ByteArray →
      Option (ByteArray × Option ByteArray)) : Option Lean.Json :=
  (jsonJweEncrypt encode header unprotected aad iv key content encrypt).map fun shared =>
    jweWire shared (layout.map (jsonJweRecipientFields encode))

def openJsonJwe (decode : String → Option ByteArray) (wire : Lean.Json) (keySize : Nat)
    (select : JweMember → Option (Option Bool))
    (unwrap : JweMember → Option ByteArray → Option ByteArray)
    (authenticate : ByteArray → Option ByteArray → ByteArray → ByteArray → Option ByteArray →
      Option ByteArray)
    (decompress : Option (ByteArray → Option ByteArray)) : Option ByteArray := do
  let (shared, members) ← readJweWire wire
  selectJwe select (fun candidate => (decodePacket decode shared candidate).bind fun packet =>
    jsonJweDecrypt keySize packet (unwrap candidate) authenticate decompress) members []

private theorem decode_optional_round_trip (encode : ByteArray → String)
    (decode : String → Option ByteArray) (value : Option ByteArray)
    (decodeEncode : ∀ bytes, decode (encode bytes) = some bytes)
    (encodeNonempty : ∀ bytes, bytes.size ≠ 0 → (encode bytes).isEmpty = false) :
    decodeOptional decode (encodeOptional encode value) = some (value.filter (·.size != 0)) := by
  cases value with
  | none => rfl
  | some bytes =>
    by_cases empty : bytes = ByteArray.empty
    · subst bytes
      rfl
    · have size : bytes.size ≠ 0 := fun h => empty (ByteArray.size_eq_zero_iff.mp h)
      have encoded : encode bytes ≠ "" := by
        intro h
        have nonempty := encodeNonempty bytes size
        rw [h] at nonempty
        cases nonempty
      simp [decodeOptional, encodeOptional, Option.filter, empty, decodeEncode, encoded]

theorem json_jwe_round_trip (encode : ByteArray → String) (decode : String → Option ByteArray)
    (header : Option String) (unprotected : Option Lean.Json) (aad iv tag : Option ByteArray)
    (key content ciphertext payload : ByteArray) (layout : Layout JsonRecipient)
    (encrypt : ByteArray → Option ByteArray → ByteArray → ByteArray →
      Option (ByteArray × Option ByteArray))
    (select : JweMember → Option (Option Bool))
    (unwrap : JweMember → Option ByteArray → Option ByteArray)
    (authenticate : ByteArray → Option ByteArray → ByteArray → ByteArray → Option ByteArray →
      Option ByteArray)
    (decompress : Option (ByteArray → Option ByteArray))
    (decodeEncode : ∀ bytes, decode (encode bytes) = some bytes)
    (encodeNonempty : ∀ bytes, bytes.size ≠ 0 → (encode bytes).isEmpty = false)
    (encrypts : encrypt key iv content (jsonAad header (encodeOptional encode aad)).toUTF8 =
      some (ciphertext, tag))
    (unwraps : ∀ recipient ∈ layout.candidates, ∀ defer,
      select (jsonJweRecipientFields encode recipient) = some (some defer) →
      unwrap (jsonJweRecipientFields encode recipient) (recipient.2.filter (·.size != 0)) = some key)
    (authenticates : authenticate key (iv.filter (·.size != 0)) ciphertext
      (jsonAad header (encodeOptional encode aad)).toUTF8 (tag.filter (·.size != 0)) = some content)
    (expands : (match decompress with | none => some content | some expand => expand content) =
      some payload)
    (valid : ∀ member ∈ (layout.map (jsonJweRecipientFields encode)).candidates,
      (select member).isSome = true)
    (selected : ∃ member ∈ (layout.map (jsonJweRecipientFields encode)).candidates,
      ∃ defer, select member = some (some defer)) :
    (writeJsonJwe encode header unprotected aad iv key content layout encrypt).bind
      (fun document => openJsonJwe decode document key.size select unwrap authenticate decompress) =
        some payload := by
  have aadSame : jsonJweExternalAad aad encode = encodeOptional encode aad := rfl
  simp only [writeJsonJwe, jsonJweEncrypt, aadSame, json_jwe_authentication_input_refines,
    encrypts, Bind.bind, Option.bind, Pure.pure, Option.map_some, openJsonJwe, read_write_jwe]
  apply selectJwe_recovers _ _ _ _ [] valid
  · intro candidate member defer chosen
    have maps : (layout.map (jsonJweRecipientFields encode)).candidates =
        layout.candidates.map (jsonJweRecipientFields encode) := by cases layout <;> rfl
    rw [maps] at member
    obtain ⟨recipient, found, rfl⟩ := List.mem_map.mp member
    have unwrapped := unwraps recipient found defer chosen
    unfold jsonJweRecipientFields at unwrapped
    simp only [decodePacket, jsonJweRecipientFields, jsonJweDecrypt, Bind.bind,
      Option.bind, Pure.pure, decodeEncode,
      decode_optional_round_trip encode decode _ decodeEncode encodeNonempty,
      unwrapped, bne_self_eq_false, Bool.false_eq_true, ite_false,
      authenticates]
    exact expands
  · simp
  · exact Or.inr selected

/-- The JSON codec contract extends either object-level round trip to serialized text. -/
theorem json_text_round_trip {α : Type} (written : Option Lean.Json)
    (render : Lean.Json → String) (parse : String → Option Lean.Json)
    (openDocument : Lean.Json → Option α)
    (preserves : ∀ doc, written = some doc → parse (render doc) = some doc)
    (value : α) (recovers : written.bind openDocument = some value) :
    (written.map render).bind (fun text => (parse text).bind openDocument) = some value := by
  cases h : written with
  | none => simp [h] at recovers
  | some doc => simpa [h, preserves doc h] using recovers

end JosekitSpec.Source
