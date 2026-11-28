import JosekitSpec.JsonSerialization
import Std.Data.TreeMap.Raw.Lemmas

namespace JosekitSpec.JsonRoundTrip

open Lean

abbrev Fields := List (String × Option Json)

def objectEntries (fields : Fields) : List (String × Json) :=
  fields.filterMap fun (key, value) => value.map fun item => (key, item)

def object (fields : Fields) : Json := Json.mkObj (objectEntries fields)

private theorem entry_mem {fields : Fields} {key : String} {value : Json} :
    (key, value) ∈ objectEntries fields ↔ (key, some value) ∈ fields := by
  constructor
  · intro h
    obtain ⟨⟨name, slot⟩, mem, eq⟩ := List.mem_filterMap.mp h
    cases slot <;> simp_all
  · intro h
    exact List.mem_filterMap.mpr ⟨(key, some value), h, rfl⟩

private theorem entries_unique {fields : Fields}
    (unique : fields.Pairwise (fun a b => a.1 ≠ b.1)) :
    (objectEntries fields).Pairwise (fun a b => ¬ compare a.1 b.1 = .eq) := by
  induction fields with
  | nil => simp [objectEntries]
  | cons x xs ih =>
    rcases x with ⟨key, slot⟩
    rw [List.pairwise_cons] at unique
    cases slot with
    | none => exact ih unique.2
    | some value =>
      change ((key, value) :: objectEntries xs).Pairwise (fun a b => ¬ compare a.1 b.1 = .eq)
      refine List.pairwise_cons.mpr ⟨?_, ih unique.2⟩
      intro entry hm eq
      rcases entry with ⟨name, item⟩
      exact unique.1 (name, some item) (entry_mem.mp hm) (Std.LawfulEqCmp.eq_of_compare eq)

private theorem different_slot {fields : Fields} {key : String} {a b : Option Json}
    (unique : fields.Pairwise (fun x y => x.1 ≠ y.1))
    (ha : (key, a) ∈ fields) (hb : (key, b) ∈ fields) : a = b := by
  induction fields with
  | nil => simp at ha
  | cons x xs ih =>
    rw [List.pairwise_cons] at unique
    rcases List.mem_cons.mp ha with h | h <;> rcases List.mem_cons.mp hb with k | k
    · exact congrArg Prod.snd (h.trans k.symm)
    · subst x
      exact (unique.1 _ k rfl).elim
    · subst x
      exact (unique.1 _ h rfl).elim
    · exact ih unique.2 h k

private theorem get_raw (fields : Fields) (key : String) :
    ((object fields).getObjVal? key).toOption =
      (Std.TreeMap.Raw.ofList (cmp := compare) (objectEntries fields))[key]? := by
  change (match (Std.TreeMap.Raw.ofList (cmp := compare) (objectEntries fields)).get? key with
    | some value => Except.ok value
    | none => Except.error ("property not found: " ++ key)).toOption =
      (Std.TreeMap.Raw.ofList (cmp := compare) (objectEntries fields)).get? key
  cases (Std.TreeMap.Raw.ofList (cmp := compare) (objectEntries fields)).get? key <;> rfl

private theorem lookup_object {fields : Fields} {key : String} {slot : Option Json}
    (unique : fields.Pairwise (fun a b => a.1 ≠ b.1))
    (mem : (key, slot) ∈ fields) : ((object fields).getObjVal? key).toOption = slot := by
  have found (value : Json) (hv : (key, value) ∈ objectEntries fields) :
      (Std.TreeMap.Raw.ofList (cmp := compare) (objectEntries fields))[key]? = some value :=
    Std.TreeMap.Raw.getElem?_ofList_of_mem (Std.ReflCmp.compare_self (cmp := compare))
      (entries_unique unique) hv
  rw [get_raw]
  cases slot with
  | some value => exact found value (entry_mem.mpr mem)
  | none =>
    have missing : ((objectEntries fields).map Prod.fst).contains key = false := by
      apply Bool.eq_false_iff.mpr
      intro h
      obtain ⟨⟨name, value⟩, hv, rfl⟩ := List.mem_map.mp (List.contains_iff_mem.mp h)
      have impossible := different_slot unique (entry_mem.mp hv) mem
      cases impossible
    exact Std.TreeMap.Raw.getElem?_ofList_of_contains_eq_false (cmp := compare) missing

def lookup (fields : Fields) (key : String) : Option Json :=
  (fields.find? (fun field => field.1 == key)).bind Prod.snd

theorem object_lookup {fields : Fields} (unique : fields.Pairwise (fun a b => a.1 ≠ b.1))
    (key : String) : ((object fields).getObjVal? key).toOption = lookup fields key := by
  unfold lookup
  cases h : fields.find? (fun field => field.1 == key) with
  | some field =>
    obtain ⟨name, slot⟩ := field
    have hp := List.find?_some h
    have eq : name = key := by simpa using hp
    subst name
    exact lookup_object unique (List.mem_of_find?_eq_some h)
  | none =>
    have missing : ((objectEntries fields).map Prod.fst).contains key = false := by
      apply Bool.eq_false_iff.mpr
      intro present
      obtain ⟨⟨name, value⟩, hv, rfl⟩ := List.mem_map.mp (List.contains_iff_mem.mp present)
      have miss := List.find?_eq_none.mp h _ (entry_mem.mp hv)
      simp at miss
    rw [get_raw]
    exact Std.TreeMap.Raw.getElem?_ofList_of_contains_eq_false (cmp := compare) missing

/-- A successfully emitted General object always has at least one candidate. -/
inductive Layout (α : Type) where
  | flattened (candidate : α)
  | general (first : α) (rest : List α)

def Layout.candidates : Layout α → List α
  | .flattened candidate => [candidate]
  | .general first rest => first :: rest

def assemble (shared : Fields) (arrayName : String) (fields : α → Fields) : Layout α → Fields
  | .flattened candidate => shared ++ fields candidate
  | .general first rest => shared ++ [(arrayName,
      some (.arr (((first :: rest).map (object ∘ fields)).toArray)))]


/-- Keep the two envelope forms distinct while preserving candidate order. -/
def Layout.map (f : α → β) : Layout α → Layout β
  | .flattened candidate => .flattened (f candidate)
  | .general first rest => .general (f first) (rest.map f)

def Layout.mapM (f : α → Option β) : Layout α → Option (Layout β)
  | .flattened candidate => (f candidate).map .flattened
  | .general first rest => do return .general (← f first) (← rest.mapM f)

theorem Layout.mapM_eq_map (layout : Layout α) (f : α → Option β) (g : α → β)
    (agree : ∀ candidate ∈ layout.candidates, f candidate = some (g candidate)) :
    layout.mapM f = some (layout.map g) := by
  cases layout with
  | flattened candidate => simp [mapM, map, agree candidate (by simp [candidates])]
  | general first rest =>
    have restAgree : ∀ candidate ∈ rest, f candidate = some (g candidate) :=
      fun candidate member => agree candidate (List.mem_cons_of_mem _ member)
    have restResult : rest.mapM f = some (rest.map g) := by
      clear agree
      induction rest with
      | nil => rfl
      | cons x xs ih =>
        have hx := restAgree x (by simp)
        have ht : ∀ candidate ∈ xs, f candidate = some (g candidate) :=
          fun candidate member => restAgree candidate (List.mem_cons_of_mem _ member)
        simp [List.mapM_cons, hx, ih ht, Bind.bind, Option.bind, Pure.pure]
    simp [mapM, map, agree first (by simp [candidates]), restResult, Bind.bind, Pure.pure]

structure JwsMember where
  protectedSegment : String
  header : Option Json
  signature : String

def JwsMember.fields (candidate : JwsMember) : Fields :=
  [("protected", some (.str candidate.protectedSegment)),
   ("header", candidate.header),
   ("signature", some (.str candidate.signature))]

def jwsSigningInput (protectedHeader payload : String) : ByteArray :=
  (protectedHeader ++ "." ++ payload).toUTF8

def jwsWire (payload : String) (layout : Layout JwsMember) : Json :=
  object (assemble [("payload",some (.str payload))] "signatures" JwsMember.fields layout)

def readString (json : Json) (name : String) : Option String :=
  (json.getObjVal? name).toOption.bind text

def readOptionalString (json : Json) (name : String) : Option (Option String) :=
  optionalField json name text

def readJwsCandidate (json : Json) : Option JwsMember := do
  return ⟨← readString json "protected", (json.getObjVal? "header").toOption,
    ← readString json "signature"⟩

def readJwsWire (json : Json) : Option (String × List JwsMember) := do
  let payload ← readString json "payload"
  let candidates ← members json "signatures"
  return (payload, ← candidates.mapM readJwsCandidate)

structure JweMember where
  header : Option Json
  encryptedKey : Option String

def JweMember.fields (candidate : JweMember) : Fields :=
  [("header", candidate.header), ("encrypted_key", candidate.encryptedKey.map Json.str)]

theorem empty_recipient : object (JweMember.fields ⟨none, none⟩) = Json.mkObj [] := rfl

structure JweShared where
  protectedSegment : Option String
  unprotected : Option Json
  aad : Option String
  iv : Option String
  ciphertext : String
  tag : Option String

def JweShared.fields (shared : JweShared) : Fields :=
  [("protected", shared.protectedSegment.map Json.str), ("unprotected", shared.unprotected),
   ("aad", shared.aad.map Json.str), ("iv", shared.iv.map Json.str),
   ("ciphertext", some (.str shared.ciphertext)), ("tag", shared.tag.map Json.str)]

def jweWire (shared : JweShared) (layout : Layout JweMember) : Json :=
  object (assemble shared.fields "recipients" JweMember.fields layout)

def readJweCandidate (json : Json) : Option JweMember := do
  return ⟨(json.getObjVal? "header").toOption, ← readOptionalString json "encrypted_key"⟩

def readJweShared (json : Json) : Option JweShared := do
  return ⟨← readOptionalString json "protected", (json.getObjVal? "unprotected").toOption,
    ← readOptionalString json "aad", ← readOptionalString json "iv",
    ← readString json "ciphertext", ← readOptionalString json "tag"⟩

def readJweWire (json : Json) : Option (JweShared × List JweMember) := do
  let shared ← readJweShared json
  let candidates ← members json "recipients"
  return (shared, ← candidates.mapM readJweCandidate)


private theorem optionalField_of_lookup {α : Type} (json : Json) (key : String)
    (read : Json → Option α) :
    optionalField json key read = match (json.getObjVal? key).toOption with
      | none => some none
      | some value => (read value).map some := by
  unfold optionalField
  cases json.getObjVal? key <;> rfl

private theorem object_read (fields : Fields) : readObj (object fields) = some (object fields) := rfl

private theorem members_flattened (fields : Fields) (key : String)
    (missing : ((object fields).getObjVal? key).toOption = none) :
    members (object fields) key = some [object fields] := by
  simp [members, object_read, optionalField_of_lookup, missing, Bind.bind, Option.bind]

private theorem mapM_object_read (fields : α → Fields) (items : List α) :
    (items.map (object ∘ fields)).mapM readObj = some (items.map (object ∘ fields)) := by
  induction items with
  | nil => rfl
  | cons first rest ih =>
    simp [List.mapM_cons, object_read, ih, Bind.bind, Option.bind, Pure.pure]

private theorem members_general (fields : Fields) (key : String)
    (candidateFields : α → Fields) (first : α) (rest : List α)
    (found : ((object fields).getObjVal? key).toOption =
      some (.arr (((first :: rest).map (object ∘ candidateFields)).toArray))) :
    members (object fields) key = some ((first :: rest).map (object ∘ candidateFields)) := by
  simp only [members, object_read, optionalField_of_lookup, found]
  change (do
    let _ ← some (object fields)
    let list ← some (some (((first :: rest).map (object ∘ candidateFields)).toArray.toList))
    match list with
    | none => some [object fields]
    | some [] => none
    | some items => items.mapM readObj) = _
  rw [List.toList_toArray]
  exact mapM_object_read candidateFields (first :: rest)

private theorem text_str (s : String) : text (.str s) = some s := rfl

private theorem optional_string (v : Option String) : (match v.map Json.str with
    | none => some none | some value => (text value).map some) = some v := by
  cases v <;> rfl

private theorem jws_candidate_object (candidate : JwsMember) :
    readJwsCandidate (object candidate.fields) = some candidate := by
  have unique : candidate.fields.Pairwise (fun a b => a.1 ≠ b.1) := by simp [JwsMember.fields]
  simp only [readJwsCandidate, readString, object_lookup unique]
  cases candidate
  simp [JwsMember.fields, lookup, text_str, Bind.bind, Option.bind, Pure.pure]

private theorem jwe_candidate_object (candidate : JweMember) :
    readJweCandidate (object candidate.fields) = some candidate := by
  have unique : candidate.fields.Pairwise (fun a b => a.1 ≠ b.1) := by simp [JweMember.fields]
  simp only [readJweCandidate, readOptionalString, optionalField_of_lookup, object_lookup unique]
  cases candidate
  simp [JweMember.fields, lookup, optional_string, Bind.bind, Option.bind, Pure.pure]

private theorem mapM_read_candidates (fields : α → Fields) (read : Json → Option α)
    (correct : ∀ candidate, read (object (fields candidate)) = some candidate) (values : List α) :
    (values.map (object ∘ fields)).mapM read = some values := by
  induction values with
  | nil => rfl
  | cons first rest ih =>
    simp only [List.map_cons, Function.comp_apply, List.mapM_cons, correct, ih]
    rfl

theorem read_write_jws (payload : String) (layout : Layout JwsMember) :
    readJwsWire (jwsWire payload layout) = some (payload, layout.candidates) := by
  cases layout with
  | flattened candidate =>
    let all : Fields := [("payload",some (.str payload))] ++ candidate.fields
    have unique : all.Pairwise (fun a b => a.1 ≠ b.1) := by simp [all, JwsMember.fields]
    have absent : ((object all).getObjVal? "signatures").toOption = none := by
      rw [object_lookup unique]
      simp [all, JwsMember.fields, lookup]
    have candidateRead : readJwsCandidate (object all) = some candidate := by
      simp only [readJwsCandidate, readString, object_lookup unique]
      cases candidate
      simp [all, JwsMember.fields, lookup, text_str, Bind.bind, Option.bind, Pure.pure]
    have payloadRead : readString (object all) "payload" = some payload := by
      simp only [readString, object_lookup unique]
      simp [all, lookup, text_str]
    have listRead : ([object all] : List Json).mapM readJwsCandidate = some [candidate] := by
      simp only [List.mapM_cons, candidateRead]
      rfl
    change readJwsWire (object all) = some (payload, [candidate])
    simp only [readJwsWire, payloadRead, members_flattened all _ absent, Bind.bind, Option.bind,
      listRead]
    rfl
  | general first rest =>
    let all := assemble [("payload",some (.str payload))] "signatures" JwsMember.fields
      (Layout.general first rest)
    have unique : all.Pairwise (fun a b => a.1 ≠ b.1) := by simp [all, assemble]
    have found : ((object all).getObjVal? "signatures").toOption =
        some (.arr (((first :: rest).map (object ∘ JwsMember.fields)).toArray)) := by
      rw [object_lookup unique]
      simp [all, assemble, lookup]
    have payloadRead : readString (object all) "payload" = some payload := by
      simp only [readString, object_lookup unique]
      simp [all, assemble, lookup, text_str]
    change readJwsWire (object all) = some (payload, first :: rest)
    simp only [readJwsWire, payloadRead, members_general all _ _ _ _ found,
      Bind.bind, Option.bind, mapM_read_candidates _ _ jws_candidate_object]
    rfl

theorem read_write_jwe (shared : JweShared) (layout : Layout JweMember) :
    readJweWire (jweWire shared layout) = some (shared, layout.candidates) := by
  cases layout with
  | flattened candidate =>
    let all := shared.fields ++ candidate.fields
    have unique : all.Pairwise (fun a b => a.1 ≠ b.1) := by
      simp [all, JweShared.fields, JweMember.fields]
    have absent : ((object all).getObjVal? "recipients").toOption = none := by
      rw [object_lookup unique]
      simp [all, JweShared.fields, JweMember.fields, lookup]
    have candidateRead : readJweCandidate (object all) = some candidate := by
      simp only [readJweCandidate, readOptionalString, optionalField_of_lookup, object_lookup unique]
      cases candidate
      simp [all, JweShared.fields, JweMember.fields, lookup, optional_string, Bind.bind, Option.bind]
    have sharedRead : readJweShared (object all) = some shared := by
      simp only [readJweShared, readString, readOptionalString, optionalField_of_lookup,
        object_lookup unique]
      cases shared
      simp [all, JweShared.fields, lookup, text_str, optional_string, Bind.bind, Option.bind]
    have listRead : ([object all] : List Json).mapM readJweCandidate = some [candidate] := by
      simp only [List.mapM_cons, candidateRead]
      rfl
    change readJweWire (object all) = some (shared, [candidate])
    simp only [readJweWire, sharedRead, members_flattened all _ absent, Bind.bind, Option.bind,
      listRead]
    rfl
  | general first rest =>
    let all := assemble shared.fields "recipients" JweMember.fields (Layout.general first rest)
    have unique : all.Pairwise (fun a b => a.1 ≠ b.1) := by simp [all, assemble, JweShared.fields]
    have found : ((object all).getObjVal? "recipients").toOption =
        some (.arr (((first :: rest).map (object ∘ JweMember.fields)).toArray)) := by
      rw [object_lookup unique]
      simp [all, assemble, JweShared.fields, lookup]
    have sharedRead : readJweShared (object all) = some shared := by
      simp only [readJweShared, readString, readOptionalString, optionalField_of_lookup,
        object_lookup unique]
      cases shared
      simp [all, assemble, JweShared.fields, lookup, text_str, optional_string, Bind.bind, Option.bind]
    change readJweWire (object all) = some (shared, first :: rest)
    simp only [readJweWire, sharedRead, members_general all _ _ _ _ found, Bind.bind, Option.bind,
      mapM_read_candidates _ _ jwe_candidate_object]
    rfl


/-- A selector returns an error, skips a candidate, or supplies its verification mode. -/
def selectJws (select : JwsMember → Option (Option Bool)) :
    List JwsMember → Option (JwsMember × Bool)
  | [] => none
  | candidate :: rest =>
    match select candidate with
    | none => none
    | some none => selectJws select rest
    | some (some raw) => some (candidate, raw)

theorem selectJws_of_prefix (select : JwsMember → Option (Option Bool))
    (earlier rest : List JwsMember) (candidate : JwsMember) (raw : Bool)
    (skipped : ∀ item ∈ earlier, select item = some none)
    (selected : select candidate = some (some raw)) :
    selectJws select (earlier ++ candidate :: rest) = some (candidate, raw) := by
  induction earlier with
  | nil => simp [selectJws, selected]
  | cons first tail ih =>
    simp [selectJws, skipped first (by simp), ih (fun item hm => skipped item (by simp [hm]))]

structure JwePacket where
  aad : ByteArray
  encryptedKey : Option ByteArray
  iv : Option ByteArray
  ciphertext : ByteArray
  tag : Option ByteArray

def encodeOptional (encode : ByteArray → String) (value : Option ByteArray) : Option String :=
  (value.filter (·.size != 0)).map encode

def decodeOptional (decode : String → Option ByteArray) (value : Option String) :
    Option (Option ByteArray) :=
  value.mapM fun str => if str.isEmpty then none else decode str

def decodePacket (decode : String → Option ByteArray) (shared : JweShared)
    (candidate : JweMember) : Option JwePacket := do
  let _ ← decodeOptional decode shared.aad
  return ⟨(jsonAad shared.protectedSegment shared.aad).toUTF8,
    ← decodeOptional decode candidate.encryptedKey, ← decodeOptional decode shared.iv,
    ← decode shared.ciphertext, ← decodeOptional decode shared.tag⟩

/-- An explicit or unrestricted key ID is tried immediately. Missing candidate IDs are deferred. -/
def selectJwe (select : JweMember → Option (Option Bool)) (openCandidate : JweMember → Option ByteArray) :
    List JweMember → List JweMember → Option ByteArray
  | [], deferred => deferred.findSome? openCandidate
  | candidate :: rest, deferred =>
    match select candidate with
    | none => none
    | some none => selectJwe select openCandidate rest deferred
    | some (some false) => openCandidate candidate
    | some (some true) => selectJwe select openCandidate rest (deferred ++ [candidate])

theorem selectJwe_recovers (select : JweMember → Option (Option Bool))
    (openCandidate : JweMember → Option ByteArray) (payload : ByteArray)
    (remaining deferred : List JweMember)
    (valid : ∀ candidate ∈ remaining, (select candidate).isSome = true)
    (opens : ∀ candidate ∈ remaining, ∀ defer, select candidate = some (some defer) →
      openCandidate candidate = some payload)
    (pending : ∀ candidate ∈ deferred, openCandidate candidate = some payload)
    (eligible : deferred ≠ [] ∨ ∃ candidate ∈ remaining, ∃ defer, select candidate = some (some defer)) :
    selectJwe select openCandidate remaining deferred = some payload := by
  induction remaining generalizing deferred with
  | nil =>
    cases deferred with
    | nil => simp at eligible
    | cons head tail =>
      simp [selectJwe, pending head (by simp)]
  | cons candidate rest ih =>
    have restValid : ∀ item ∈ rest, (select item).isSome = true :=
      fun item hm => valid item (by simp [hm])
    have restOpens : ∀ item ∈ rest, ∀ defer, select item = some (some defer) →
        openCandidate item = some payload :=
      fun item hm => opens item (by simp [hm])
    cases selected : select candidate with
    | none => simp [selected] at valid
    | some choice =>
      cases choice with
      | none =>
        simp only [selectJwe, selected]
        apply ih deferred restValid restOpens pending
        rcases eligible with queued | ⟨item, member, defer, matchItem⟩
        · exact Or.inl queued
        · rcases List.mem_cons.mp member with same | inRest
          · subst item
            simp [selected] at matchItem
          · exact Or.inr ⟨item, inRest, defer, matchItem⟩
      | some defer =>
        cases defer with
        | false => simpa [selectJwe, selected] using opens candidate (by simp) false selected
        | true =>
          simp only [selectJwe, selected]
          apply ih (deferred ++ [candidate]) restValid restOpens
          · intro item hm
            rcases List.mem_append.mp hm with wasPending | added
            · exact pending item wasPending
            · have same := List.mem_singleton.mp added
              subst item
              exact opens candidate (by simp) true selected
          · exact Or.inl (by simp)

end JosekitSpec.JsonRoundTrip
