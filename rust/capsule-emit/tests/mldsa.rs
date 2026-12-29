//! ML-DSA producer signing and verification (capsule-evidence#1061): the AAC
//! `vectors/pq-mldsa` envelope and record cases, Rust-signed records under
//! the reference verifier, signed statements, a failing signer, and ledgers
//! holding Ed25519 and ML-DSA lines reopened under both layouts.

use std::path::{Path, PathBuf};
use std::sync::Arc;

mod common;

use agent_action_capsule::cosekey;
use capsule_evidence::capsule::{
    attach_producer_envelope, payload_bytes, seal_local_record, CapsuleInput, ChainLink,
    EnvelopeError, LocalRecordHeader, SealError,
};
use capsule_evidence::cose::{
    build_signed_statement, build_signed_statement_with, key_id, ml_dsa_key, protected_kid,
    sign_producer_envelope, sign_producer_envelope_with, verify_envelope_with_keys,
    verify_producer_envelope, verify_producer_envelope_with_keys, verify_signed_statement_with_key,
    EnvelopeCheckError, ProducerSigner, SignError, SignedStatementInput, VerifyError,
};
use capsule_evidence::ledger::{
    check_statement_matches, check_statement_matches_with_keys, counterparty_citation_keys, Ledger,
    LedgerError,
};
use capsule_evidence::mldsa::MlDsaSigningKey;
use capsule_evidence_artifact::Store;
use cll::log::EntryStore;
use ed25519_dalek::SigningKey;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const ISSUER: &str = "mldsa-test";
const CONTENT_TYPE: &str = "application/vnd.agent-action-capsule+json";
const NAMESPACE: &str = "ledger";
const LOG_ID: &str = "mldsa-test-log";

fn vectors(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/aac-pq-mldsa")
        .join(name)
        .join("vectors.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn cose_keys(case: &Value) -> Vec<cosekey::Key> {
    case["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| cosekey::parse(&hex::decode(k.as_str().unwrap()).unwrap()).unwrap())
        .collect()
}

/// The vectors' key derivation: SHA-256 of `aac-pq-vectors/<label>`.
fn vector_seed(label: &str) -> [u8; 32] {
    Sha256::digest(format!("aac-pq-vectors/{label}").as_bytes()).into()
}

fn ed_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn ml65() -> MlDsaSigningKey {
    MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[65u8; 32]).unwrap()
}

fn ml87() -> MlDsaSigningKey {
    MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA87, &[87u8; 32]).unwrap()
}

fn ml87_cnsa() -> MlDsaSigningKey {
    ml87().with_cnsa2().unwrap()
}

// ---------------------------------------------------------------------------
// AAC vectors
// ---------------------------------------------------------------------------

#[test]
fn envelope_vectors_verify_as_aac_expects() {
    let set = vectors("envelope");
    let cases = set["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let expected = &case["expected"];
        let result = verify_envelope_with_keys(
            case["capsule_id"].as_str().unwrap(),
            &hex::decode(case["envelope"].as_str().unwrap()).unwrap(),
            &cose_keys(case),
        );
        assert_eq!(result.ok, expected["ok"].as_bool().unwrap(), "{name}");
        let codes: Vec<&str> = result.findings.iter().map(|f| f.code.as_str()).collect();
        let want: Vec<&str> = expected["finding_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        assert_eq!(codes, want, "{name}");
        if result.ok {
            assert_eq!(result.alg, expected["alg"].as_i64().unwrap(), "{name}");
            assert_eq!(
                hex::encode(&result.public_key),
                expected["public_key_hex"].as_str().unwrap(),
                "{name}"
            );
        }
    }
}

#[test]
fn record_vectors_grade_as_aac_expects() {
    let set = vectors("record");
    let cases = set["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 23);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let keys = cose_keys(case);
        let got = match verify_producer_envelope_with_keys(&case["record"], &keys) {
            Ok(verified) => {
                assert_eq!(verified.key_id, case["record"]["key_id"].as_str().unwrap());
                "authored"
            }
            Err(EnvelopeCheckError::Unresolved(_)) => "unchecked",
            Err(EnvelopeCheckError::Invalid(_)) => "invalid",
        };
        assert_eq!(got, case["expected"]["verdict"].as_str().unwrap(), "{name}");
        // The same verdict as the reference grading.
        let (reference, _) = agent_action_capsule::envelope::verify_record_signature_with_keys(
            &case["record"],
            &keys,
        );
        assert_eq!(got, reference, "{name}");
    }
}

/// A key from a vector seed is the vectors' key: the 32-byte seed form is
/// the one Go's `mldsa.NewPrivateKey` reads.
#[test]
fn a_vector_seed_gives_the_vector_key() {
    let set = vectors("envelope");
    let case = |name: &str| {
        set["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()
            .clone()
    };
    for (alg, label, name) in [
        (cosekey::ALG_MLDSA65, "producer/ml-dsa-65", "mldsa65-valid"),
        (cosekey::ALG_MLDSA87, "producer/ml-dsa-87", "mldsa87-valid"),
    ] {
        let key = MlDsaSigningKey::from_seed(alg, &vector_seed(label)).unwrap();
        assert_eq!(
            hex::encode(key.public_key()),
            case(name)["expected"]["public_key_hex"].as_str().unwrap(),
            "{name}"
        );
        // Its kid is the vector envelope's kid.
        let envelope = hex::decode(case(name)["envelope"].as_str().unwrap()).unwrap();
        assert_eq!(protected_kid(&envelope).unwrap(), key.kid(), "{name}");
    }
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

fn header() -> LocalRecordHeader<'static> {
    LocalRecordHeader {
        operator: "example-operator",
        developer: "capsule-emit/mldsa-test",
        provider: "example-provider",
        model_id: "example-model",
    }
}

fn local_record<S: ProducerSigner + ?Sized>(n: usize, chain: Option<&str>, signer: &S) -> Value {
    let chain = chain.map(|p| ChainLink {
        parent_capsule_id: p.to_string(),
        relation: "follows".to_string(),
    });
    let mut blocks = Map::new();
    blocks.insert("observed".into(), json!({ "n": n }));
    seal_local_record(
        &header(),
        format!("example/mldsa/{n:08}"),
        blocks,
        None,
        chain,
        signer,
    )
    .unwrap()
}

#[test]
fn an_ml_dsa_record_verifies_under_the_reference_verifier() {
    let signers: [(&str, &dyn ProducerSigner, usize); 3] = [
        ("ML-DSA-65", &ml65(), 32),
        ("ML-DSA-87", &ml87(), 32),
        ("ML-DSA-87 CNSA 2.0", &ml87_cnsa(), 48),
    ];
    for (name, signer, kid_len) in signers {
        let record = local_record(1, None, signer);
        let key = signer.cose_key();
        let envelope = hex::decode(record["signature"].as_str().unwrap()).unwrap();
        assert_eq!(protected_kid(&envelope).unwrap().len(), kid_len, "{name}");
        assert_eq!(record["key_id"], json!(key_id(signer)), "{name}");

        let verified =
            verify_producer_envelope_with_keys(&record, std::slice::from_ref(&key)).unwrap();
        assert_eq!(verified.alg, signer.alg(), "{name}");
        assert_eq!(verified.public_key, key.public, "{name}");
        assert_eq!(verified.key_id, key_id(signer), "{name}");

        let (verdict, findings) =
            agent_action_capsule::envelope::verify_record_signature_with_keys(&record, &[key]);
        assert_eq!(verdict, "authored", "{name}: {findings:?}");

        // Without the key the signature cannot be checked: unresolved, not
        // invalid, and the keyless verifier says so too.
        assert!(matches!(
            verify_producer_envelope_with_keys(&record, &[]),
            Err(EnvelopeCheckError::Unresolved(_))
        ));
        assert!(verify_producer_envelope(&record)
            .unwrap_err()
            .contains("not resolved"));
        // Another key of the same alg resolves nothing either.
        assert!(matches!(
            verify_producer_envelope_with_keys(
                &record,
                &[MlDsaSigningKey::from_seed(signer.alg(), &[1u8; 32])
                    .unwrap()
                    .cose_key()]
            ),
            Err(EnvelopeCheckError::Unresolved(_))
        ));
    }
}

#[test]
fn an_altered_ml_dsa_record_is_invalid() {
    let signer = ml65();
    let keys = [signer.cose_key()];
    let record = local_record(2, None, &signer);

    let mut content = record.clone();
    content["action_id"] = json!("example/mldsa/altered");
    assert!(matches!(
        verify_producer_envelope_with_keys(&content, &keys),
        Err(EnvelopeCheckError::Invalid(_))
    ));

    let mut swapped = record.clone();
    swapped["key_id"] = json!(key_id(&ml87()));
    assert!(matches!(
        verify_producer_envelope_with_keys(&swapped, &[signer.cose_key(), ml87().cose_key()]),
        Err(EnvelopeCheckError::Invalid(_))
    ));

    // A truncated signature.
    let envelope = hex::decode(record["signature"].as_str().unwrap()).unwrap();
    let mut truncated = record.clone();
    truncated["signature"] = json!(hex::encode(&envelope[..envelope.len() - 1]));
    assert!(matches!(
        verify_producer_envelope_with_keys(&truncated, &keys),
        Err(EnvelopeCheckError::Invalid(_))
    ));
}

#[test]
fn ed25519_signing_is_unchanged() {
    // The bytes the crate wrote before ML-DSA signing existed (5b45d619,
    // the same key and inputs): Ed25519 output must not move.
    const ENVELOPE: &str = "d284584ca301270378236170706c69636174696f6e2f6167656e742d616374696f6e2d63617073756c652d6964045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22ca0582003030303030303030303030303030303030303030303030303030303030303035840ba1e3023c1f2fb6d152b7d6f388d446a34c8bb5d646f5099ef1abda741efe13bf0e85bcaab00b45523db98dbf87ce35bff4ad3a681e1c07ed5fe9b5abf7a6d04";
    const STATEMENT: &str = "d2845840a301270378296170706c69636174696f6e2f766e642e6167656e742d616374696f6e2d63617073756c652b6a736f6e0fa2016a6d6c6473612d74657374026173a0427b7d584077a8b75b41b7cf02259362d382104b068325ac90396da0e58633c7ef698d84b620da020d4a2689ab49f6ad4e93cebbb3e6e3df9e7156cf9bc36f705b40b04d00";
    let key = ed_key();
    let digest = [3u8; 32];
    assert_eq!(hex::encode(sign_producer_envelope(&digest, &key)), ENVELOPE);
    assert_eq!(
        hex::encode(sign_producer_envelope_with(&digest, &key).unwrap()),
        ENVELOPE
    );
    let input = SignedStatementInput {
        payload: b"{}",
        issuer: ISSUER,
        subject: "s",
        content_type: CONTENT_TYPE,
    };
    assert_eq!(hex::encode(build_signed_statement(&input, &key)), STATEMENT);
    assert_eq!(
        hex::encode(build_signed_statement_with(&input, &key).unwrap()),
        STATEMENT
    );
    // A signer behind a pointer signs as itself (callers holding an
    // `Arc<SigningKey>` or a `Box<dyn ProducerSigner>` pass it as is).
    let shared = std::sync::Arc::new(ed_key());
    assert_eq!(
        hex::encode(sign_producer_envelope_with(&digest, &shared).unwrap()),
        ENVELOPE
    );
    let boxed: Box<dyn ProducerSigner> = Box::new(ed_key());
    assert_eq!(
        hex::encode(sign_producer_envelope_with(&digest, &boxed).unwrap()),
        ENVELOPE
    );
    assert_eq!(
        verify_producer_envelope(&local_record(3, None, &shared)).unwrap(),
        hex::encode(key.verifying_key().to_bytes())
    );
    let record = local_record(3, None, &key);
    let verified = verify_producer_envelope_with_keys(&record, &[]).unwrap();
    assert_eq!(verified.alg, cosekey::ALG_EDDSA);
    assert_eq!(verified.key_id, hex::encode(key.verifying_key().to_bytes()));
    assert_eq!(verify_producer_envelope(&record).unwrap(), verified.key_id);
}

#[test]
fn an_ml_dsa_statement_verifies_only_under_its_own_key() {
    let signer = ml87_cnsa();
    let input = SignedStatementInput {
        payload: b"{\"capsule_id\":\"x\"}",
        issuer: ISSUER,
        subject: "subject",
        content_type: CONTENT_TYPE,
    };
    let statement = build_signed_statement_with(&input, &signer).unwrap();
    assert_eq!(protected_kid(&statement).unwrap(), signer.kid());
    let verified = verify_signed_statement_with_key(&statement, &signer.cose_key()).unwrap();
    assert_eq!(verified.payload, input.payload);
    assert_eq!(verified.issuer.as_deref(), Some(ISSUER));
    assert_eq!(verified.subject.as_deref(), Some("subject"));
    assert_eq!(verified.content_type.as_deref(), Some(CONTENT_TYPE));

    // The other ML-DSA alg, an Ed25519 key: the alg does not fit the key.
    for key in [ml65().cose_key(), ed_key().cose_key()] {
        assert!(matches!(
            verify_signed_statement_with_key(&statement, &key),
            Err(VerifyError::KeyMismatch { .. })
        ));
    }
    // Another ML-DSA-87 key: a bad signature.
    let other = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA87, &[1u8; 32]).unwrap();
    assert!(matches!(
        verify_signed_statement_with_key(&statement, &other.cose_key()),
        Err(VerifyError::BadSignature)
    ));
    // An Ed25519 statement under its Ed25519 COSE_Key.
    let ed = build_signed_statement(&input, &ed_key());
    verify_signed_statement_with_key(&ed, &ed_key().cose_key()).unwrap();
    assert!(matches!(
        verify_signed_statement_with_key(&ed, &signer.cose_key()),
        Err(VerifyError::KeyMismatch { .. })
    ));
}

/// A signer whose signature fails, with a real key's identity.
struct FailingSigner(MlDsaSigningKey);

impl ProducerSigner for FailingSigner {
    fn alg(&self) -> i64 {
        self.0.alg()
    }
    fn kid(&self) -> Vec<u8> {
        self.0.kid()
    }
    fn cose_key(&self) -> cosekey::Key {
        self.0.cose_key()
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignError> {
        Err(SignError("the HSM is offline".to_string()))
    }
}

#[test]
fn a_failing_signer_signs_and_writes_nothing() {
    let failing = FailingSigner(ml65());
    let mut capsule = local_record(4, None, &ed_key());
    let before = capsule.clone();
    assert!(matches!(
        attach_producer_envelope(&mut capsule, &failing),
        Err(EnvelopeError::Sign(_))
    ));
    assert_eq!(capsule, before);

    let mut blocks = Map::new();
    blocks.insert("observed".into(), json!({ "n": 4 }));
    assert!(matches!(
        seal_local_record(
            &header(),
            "example/fail".into(),
            blocks,
            None,
            None,
            &failing
        ),
        Err(SealError::Sign(_))
    ));

    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) = Ledger::open(dir.path()).unwrap();
    let record = local_record(5, None, &ed_key());
    append(&mut ledger, &record, &ed_key());
    assert!(matches!(
        ledger.pad_to_bucket(4, &failing, ISSUER),
        Err(LedgerError::Sign(_))
    ));
    assert_eq!(ledger.entries(), 1);
    drop(ledger);
    let (reopened, _) = Ledger::open(dir.path()).unwrap();
    assert_eq!(reopened.entries(), 1);
}

// ---------------------------------------------------------------------------
// Ledgers
// ---------------------------------------------------------------------------

fn statement<S: ProducerSigner + ?Sized>(line: &Value, signer: &S, content_type: &str) -> Vec<u8> {
    build_signed_statement_with(
        &SignedStatementInput {
            payload: &payload_bytes(line),
            issuer: ISSUER,
            subject: line["capsule_id"].as_str().unwrap(),
            content_type,
        },
        signer,
    )
    .unwrap()
}

fn append<S: ProducerSigner + ?Sized>(ledger: &mut Ledger, line: &Value, signer: &S) {
    ledger
        .append(line, &statement(line, signer, CONTENT_TYPE))
        .unwrap();
}

/// Ed25519, ML-DSA-65 and ML-DSA-87 (CNSA 2.0) records, chained, then
/// ML-DSA-65 padding to a bucket of 8. Returns the capsule ids in order.
fn fill<S: ProducerSigner + ?Sized>(ledger: &mut Ledger, padder: &S) -> Vec<String> {
    let a = local_record(10, None, &ed_key());
    append(ledger, &a, &ed_key());
    let b = local_record(11, Some(a["capsule_id"].as_str().unwrap()), &ml65());
    append(ledger, &b, &ml65());
    let c = local_record(12, Some(b["capsule_id"].as_str().unwrap()), &ml87_cnsa());
    append(ledger, &c, &ml87_cnsa());
    assert_eq!(ledger.pad_to_bucket(8, padder, ISSUER).unwrap(), 8);
    ledger.capsule_ids_in_order()
}

fn all_keys() -> Vec<cosekey::Key> {
    vec![ml65().cose_key(), ml87_cnsa().cose_key()]
}

fn capsules_path(dir: &Path) -> PathBuf {
    dir.join("capsules.jsonl")
}

#[test]
fn a_flat_ledger_of_ed25519_and_ml_dsa_lines_reopens_with_its_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    let ids = fill(&mut ledger, &ml65());
    let head = ledger.chain_head().unwrap().to_string();
    drop(ledger);

    let (reopened, report) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    assert_eq!(report.valid_entries, 8);
    assert_eq!(reopened.entries(), 8);
    assert_eq!(reopened.chain_head(), Some(head.as_str()));
    assert_eq!(reopened.capsule_ids_in_order(), ids);
    // Each line reads back with its statement, which checks against it.
    for line in reopened.lines() {
        let value = reopened.read_line(line.offset).unwrap();
        let stmt = reopened.read_statement(&line.capsule_id).unwrap();
        check_statement_matches_with_keys(&value, &line.capsule_id, &stmt, &all_keys()).unwrap();
    }

    // A torn tail is truncated and the rest reopens.
    let mut torn = std::fs::OpenOptions::new()
        .append(true)
        .open(capsules_path(dir.path()))
        .unwrap();
    std::io::Write::write_all(&mut torn, b"{\"capsule_id\":\"ab").unwrap();
    drop(torn);
    let (_, report) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    assert!(report.truncated_torn_write_at.is_some());
    assert_eq!(report.valid_entries, 8);
}

#[test]
fn a_flat_ml_dsa_line_without_its_key_is_unresolved() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    fill(&mut ledger, &ml65());
    drop(ledger);

    // No key: the first ML-DSA line (line 2) cannot be checked.
    let err = Ledger::open(dir.path()).unwrap_err();
    assert!(
        matches!(err, LedgerError::KeyUnresolved { line: 2, .. }),
        "{err}"
    );
    // Only an unrelated key: the same.
    let unrelated = [MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[1u8; 32])
        .unwrap()
        .cose_key()];
    let err =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &unrelated).unwrap_err();
    assert!(matches!(err, LedgerError::KeyUnresolved { line: 2, .. }));
    // One key but not the other: line 3 (ML-DSA-87) is unresolved.
    let err = Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &[ml65().cose_key()])
        .unwrap_err();
    assert!(matches!(err, LedgerError::KeyUnresolved { line: 3, .. }));

    // The keyless statement check says so too.
    let (ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    let line = &ledger.lines()[1];
    let value = ledger.read_line(line.offset).unwrap();
    let stmt = ledger.read_statement(&line.capsule_id).unwrap();
    assert!(check_statement_matches(&value, &line.capsule_id, &stmt).is_err());
}

#[test]
fn an_altered_ml_dsa_envelope_or_statement_fails_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    let ids = fill(&mut ledger, &ml65());
    drop(ledger);
    let original = std::fs::read_to_string(capsules_path(dir.path())).unwrap();

    // The second line's envelope signature, one byte flipped: the capsule_id
    // still recomputes (the envelope is local-only), the envelope fails.
    let mut lines: Vec<Value> = original
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let mut envelope = hex::decode(lines[1]["signature"].as_str().unwrap()).unwrap();
    let last = envelope.len() - 1;
    envelope[last] ^= 1;
    lines[1]["signature"] = json!(hex::encode(&envelope));
    let altered: String = lines
        .iter()
        .map(|l| serde_json::to_string(l).unwrap() + "\n")
        .collect();
    std::fs::write(capsules_path(dir.path()), altered).unwrap();
    let err =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap_err();
    assert!(matches!(err, LedgerError::Envelope { .. }), "{err}");
    std::fs::write(capsules_path(dir.path()), &original).unwrap();

    // Its statement replaced by one from another ML-DSA-65 key.
    let other = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[1u8; 32]).unwrap();
    let forged = statement(&lines[1], &other, CONTENT_TYPE);
    let path = dir
        .path()
        .join("signed-statements")
        .join(format!("{}.cose", ids[1]));
    std::fs::write(&path, forged).unwrap();
    let err =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap_err();
    assert!(
        matches!(err, LedgerError::StatementInvalid { line: 2, .. }),
        "{err}"
    );
}

#[test]
fn append_refuses_an_ml_dsa_line_the_ledger_cannot_check() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) = Ledger::open(dir.path()).unwrap();
    let record = local_record(20, None, &ml65());
    let err = ledger
        .append(&record, &statement(&record, &ml65(), CONTENT_TYPE))
        .unwrap_err();
    assert!(matches!(err, LedgerError::KeyUnresolved { line: 1, .. }));
    // A statement from another key, with the key: refused.
    let (mut ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    let err = ledger
        .append(&record, &statement(&record, &ml87_cnsa(), CONTENT_TYPE))
        .unwrap_err();
    assert!(matches!(err, LedgerError::StatementInvalid { .. }));
    // A key_id that is the key's other valid thumbprint: the line would not
    // read back from a store as written, so the ledger refuses it.
    let record87 = local_record(21, None, &ml87());
    let mut other_hash = record87.clone();
    other_hash["key_id"] = json!(key_id(&ml87_cnsa()));
    verify_producer_envelope_with_keys(&other_hash, &[ml87().cose_key()]).unwrap();
    let (mut ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &[ml87().cose_key()])
            .unwrap();
    let err = ledger
        .append(&other_hash, &statement(&other_hash, &ml87(), CONTENT_TYPE))
        .unwrap_err();
    assert!(matches!(err, LedgerError::Envelope { .. }), "{err}");
    assert_eq!(ledger.entries(), 0);
}

/// `record`'s Ed25519 envelope re-signed by `ed_key()` with protected `alg`
/// set to `alg` (none when `None`): a valid Ed25519 signature over a header
/// that does not say EdDSA.
fn ed25519_envelope_saying(record: &Value, alg: Option<coset::iana::Algorithm>) -> Value {
    use coset::TaggedCborSerializable;
    use ed25519_dalek::Signer;
    let key = ed_key();
    let mut header = coset::HeaderBuilder::new()
        .content_type("application/agent-action-capsule-id".to_string())
        .key_id(key.verifying_key().to_bytes().to_vec());
    if let Some(alg) = alg {
        header = header.algorithm(alg);
    }
    let digest = hex::decode(record["capsule_id"].as_str().unwrap()).unwrap();
    let envelope = coset::CoseSign1Builder::new()
        .protected(header.build())
        .payload(digest)
        .create_signature(b"", |tbs| Signer::sign(&key, tbs).to_bytes().to_vec())
        .build()
        .to_tagged_vec()
        .unwrap();
    let mut altered = record.clone();
    altered["signature"] = json!(hex::encode(envelope));
    altered
}

#[test]
fn an_envelope_not_saying_a_profile_alg_is_invalid() {
    let record = local_record(40, None, &ed_key());
    // The re-signing itself is sound: saying EdDSA, it verifies.
    let eddsa = ed25519_envelope_saying(&record, Some(coset::iana::Algorithm::EdDSA));
    verify_producer_envelope_with_keys(&eddsa, &[]).unwrap();
    for alg in [Some(coset::iana::Algorithm::ES256), None] {
        let altered = ed25519_envelope_saying(&record, alg);
        assert!(
            matches!(
                verify_producer_envelope_with_keys(&altered, &[]),
                Err(EnvelopeCheckError::Invalid(_))
            ),
            "{alg:?}"
        );
        let dir = tempfile::tempdir().unwrap();
        let (mut ledger, _) = Ledger::open(dir.path()).unwrap();
        let err = ledger
            .append(&altered, &statement(&altered, &ed_key(), CONTENT_TYPE))
            .unwrap_err();
        assert!(matches!(err, LedgerError::StatementInvalid { .. }), "{err}");
    }
}

#[test]
fn only_a_record_with_no_envelope_reads_without_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &all_keys()).unwrap();
    let record = local_record(41, None, &ml65());
    // An envelope with its key_id stripped: not a pre-envelope record.
    let mut no_key_id = record.clone();
    no_key_id.as_object_mut().unwrap().remove("key_id");
    let err = ledger
        .append(&no_key_id, &statement(&no_key_id, &ml65(), CONTENT_TYPE))
        .unwrap_err();
    assert!(matches!(err, LedgerError::Envelope { .. }), "{err}");
    // An unparseable envelope with no key_id: refused, not read unchecked.
    let mut garbage = no_key_id.clone();
    garbage["signature"] = json!("00");
    let err = ledger
        .append(&garbage, &statement(&garbage, &ml65(), CONTENT_TYPE))
        .unwrap_err();
    assert!(matches!(err, LedgerError::StatementInvalid { .. }), "{err}");
    // No envelope at all but an ML-DSA statement: its key is unnamed.
    let mut bare = no_key_id.clone();
    bare.as_object_mut().unwrap().remove("signature");
    let err = ledger
        .append(&bare, &statement(&bare, &ml65(), CONTENT_TYPE))
        .unwrap_err();
    assert!(matches!(err, LedgerError::StatementInvalid { .. }), "{err}");
    assert!(check_statement_matches_with_keys(
        &bare,
        bare["capsule_id"].as_str().unwrap(),
        &statement(&bare, &ml65(), CONTENT_TYPE),
        &all_keys()
    )
    .is_err());
    // A pre-envelope record with an Ed25519 statement still reads.
    ledger
        .append(&bare, &statement(&bare, &ed_key(), CONTENT_TYPE))
        .unwrap();
    assert_eq!(ledger.entries(), 1);
}

#[test]
fn pad_to_bucket_with_an_ml_dsa_key_reopens_with_that_key() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) = Ledger::open(dir.path()).unwrap();
    let first = local_record(30, None, &ed_key());
    append(&mut ledger, &first, &ed_key());
    assert_eq!(ledger.pad_to_bucket(4, &ml87(), ISSUER).unwrap(), 4);
    // The signer's key joined the ledger's keys: a later ML-DSA-87 line by
    // the same key appends.
    let record = local_record(31, Some(first["capsule_id"].as_str().unwrap()), &ml87());
    append(&mut ledger, &record, &ml87());
    drop(ledger);
    assert!(matches!(
        Ledger::open(dir.path()).unwrap_err(),
        LedgerError::KeyUnresolved { line: 2, .. }
    ));
    let (ledger, _) =
        Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &[ml87().cose_key()])
            .unwrap();
    assert_eq!(ledger.entries(), 5);
}

fn trusted() -> Vec<Vec<u8>> {
    vec![
        ed_key().verifying_key().to_bytes().to_vec(),
        ml65().public_key().to_vec(),
        ml87().public_key().to_vec(),
    ]
}

type Artifacts = Arc<dyn Store + Send + Sync>;
type Log = Arc<dyn EntryStore + Send + Sync>;

fn sqlite(dir: &Path) -> (Log, Artifacts) {
    let db = dir.join("ledger.db");
    if !db.exists() {
        cll::log::sqlite::SqliteStore::init(&db, LOG_ID).unwrap();
    }
    let log = Arc::new(cll::log::sqlite::SqliteStore::open(&db, LOG_ID).unwrap());
    let artifacts = capsule_evidence_artifact::sqlite::SqliteStore::new(
        rusqlite::Connection::open(&db).unwrap(),
        NAMESPACE,
        trusted(),
    )
    .unwrap();
    artifacts.init().unwrap();
    (log, Arc::new(artifacts))
}

#[test]
fn a_store_backed_ledger_keeps_the_ml_dsa_key_and_reopens_without_one() {
    // Memory stores, kept across the reopen through their Arcs.
    let artifacts: Artifacts = Arc::new(
        capsule_evidence_artifact::memory::MemoryStore::new(NAMESPACE, trusted()).unwrap(),
    );
    artifacts.init().unwrap();
    let log: Log = Arc::new(cll::log::memory::MemoryStore::new());
    let (mut ledger, _) = Ledger::open_stores_with_keys(
        log.clone(),
        artifacts.clone(),
        counterparty_citation_keys,
        &all_keys(),
    )
    .unwrap();
    let a = local_record(40, None, &ed_key());
    append(&mut ledger, &a, &ed_key());
    let b = local_record(41, Some(a["capsule_id"].as_str().unwrap()), &ml65());
    append(&mut ledger, &b, &ml65());
    let c = local_record(42, Some(b["capsule_id"].as_str().unwrap()), &ml87());
    append(&mut ledger, &c, &ml87());
    assert_eq!(ledger.pad_to_bucket(4, &ml65(), ISSUER).unwrap(), 4);
    let ids = ledger.capsule_ids_in_order();
    drop(ledger);

    // The stored record keeps the ML-DSA key beside it.
    let stored = artifacts.get(&ids[1]).unwrap();
    let key = stored
        .artifacts
        .iter()
        .find(|a| a.name == "producer_public_key")
        .unwrap();
    assert_eq!(key.content.as_deref(), Some(ml65().public_key()));
    assert!(key.binding.is_empty());
    assert!(!artifacts
        .get(&ids[0])
        .unwrap()
        .artifacts
        .iter()
        .any(|a| a.name == "producer_public_key"));

    // No keys from the caller: the stored ones resolve every line, and each
    // reads back as the line it was written from.
    let (reopened, report) = Ledger::open_stores(log, artifacts).unwrap();
    assert_eq!(report.valid_entries, 4);
    assert_eq!(reopened.capsule_ids_in_order(), ids);
    let line = reopened.read_line(reopened.lines()[1].offset).unwrap();
    assert_eq!(line, b);
}

#[test]
fn a_sqlite_ledger_of_ed25519_and_ml_dsa_lines_reopens_without_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (log, artifacts) = sqlite(dir.path());
    let (mut ledger, _) = Ledger::open_stores_with_keys(
        log,
        artifacts,
        counterparty_citation_keys,
        &[ml65().cose_key(), ml87().cose_key()],
    )
    .unwrap();
    let a = local_record(50, None, &ed_key());
    append(&mut ledger, &a, &ed_key());
    let b = local_record(51, Some(a["capsule_id"].as_str().unwrap()), &ml87());
    append(&mut ledger, &b, &ml87());
    assert_eq!(ledger.pad_to_bucket(4, &ml65(), ISSUER).unwrap(), 4);
    let ids = ledger.capsule_ids_in_order();
    drop(ledger);

    let (log, artifacts) = sqlite(dir.path());
    let (reopened, report) = Ledger::open_stores(log, artifacts).unwrap();
    assert_eq!(report.valid_entries, 4);
    assert_eq!(reopened.capsule_ids_in_order(), ids);
    let entry = reopened.lookup(&ids[1]).unwrap().unwrap();
    assert_eq!(entry.capsule, b);
    check_statement_matches_with_keys(
        &entry.capsule,
        &ids[1],
        &entry.signed_statement,
        &[ml87().cose_key()],
    )
    .unwrap();
}

#[test]
fn a_store_backed_append_needs_the_ml_dsa_key() {
    let dir = tempfile::tempdir().unwrap();
    let (log, artifacts) = sqlite(dir.path());
    let (mut ledger, _) = Ledger::open_stores(log, artifacts).unwrap();
    let record = local_record(60, None, &ml65());
    let err = ledger
        .append(&record, &statement(&record, &ml65(), CONTENT_TYPE))
        .unwrap_err();
    assert!(matches!(err, LedgerError::KeyUnresolved { .. }), "{err}");
    assert_eq!(ledger.entries(), 0);
}

#[test]
fn ml_dsa_key_reads_raw_keys_by_length() {
    assert_eq!(ml_dsa_key(ml65().public_key()).unwrap(), ml65().cose_key());
    assert_eq!(ml_dsa_key(ml87().public_key()).unwrap(), ml87().cose_key());
    assert!(ml_dsa_key(&[0u8; 32]).is_none());
}

/// Writes `tests/fixtures/rust_mldsa65_record.json`, the Rust-signed record
/// Go's `go/rust_mldsa_interop_test.go` verifies, when
/// `CAPSULE_EMIT_WRITE_MLDSA_FIXTURE` is set; otherwise checks that the
/// committed one still verifies here under its stated key.
#[test]
fn the_go_interop_fixture_verifies() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust_mldsa65_record.json");
    let signer =
        MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &vector_seed("rust/interop")).unwrap();
    if std::env::var_os("CAPSULE_EMIT_WRITE_MLDSA_FIXTURE").is_some() {
        let mut capsule = common::seal_as_stored(&interop_input());
        // An ML-DSA signature is new at every signing, and Go compares bundles
        // of this record byte for byte: the same record keeps its signature.
        let stored = std::fs::read(&path).ok();
        let stored: Option<Value> = stored.and_then(|raw| serde_json::from_slice(&raw).ok());
        if stored.is_none_or(|f| f["record"]["capsule_id"] != capsule["capsule_id"]) {
            attach_producer_envelope(&mut capsule, &signer).unwrap();
            let fixture = json!({
                "description": "A capsule sealed and signed by the Rust crate with ML-DSA-65 (capsule-evidence#1061); its key is the seed SHA-256(\"aac-pq-vectors/rust/interop\"). Regenerate with CAPSULE_EMIT_WRITE_MLDSA_FIXTURE=1 cargo test -p capsule-evidence --test mldsa.",
                "public_key_hex": hex::encode(signer.public_key()),
                "record": capsule,
            });
            std::fs::write(
                &path,
                serde_json::to_string_pretty(&fixture).unwrap() + "\n",
            )
            .unwrap();
        }
    }
    let fixture: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        fixture["public_key_hex"].as_str().unwrap(),
        hex::encode(signer.public_key())
    );
    let verified =
        verify_producer_envelope_with_keys(&fixture["record"], &[signer.cose_key()]).unwrap();
    assert_eq!(verified.alg, cosekey::ALG_MLDSA65);
    let (verdict, _) = agent_action_capsule::envelope::verify_record_signature_with_keys(
        &fixture["record"],
        &[signer.cose_key()],
    );
    assert_eq!(verdict, "authored");
}

fn interop_input() -> CapsuleInput {
    CapsuleInput {
        action_id: "example/rust-mldsa/00000001".to_string(),
        action_type: "decide".to_string(),
        operator: "example-operator".to_string(),
        developer: "capsule-emit/mldsa-interop".to_string(),
        timestamp: "2026-12-21T00:00:00Z".to_string(),
        domain: Some("action".to_string()),
        provenance: Some("collector".to_string()),
        model_id: "example-model".to_string(),
        provider: "example-provider".to_string(),
        agent_input_digest: format!("{:064x}", 1),
        agent_output_digest: Some(format!("{:064x}", 2)),
        tool_calls_digest: None,
        reasoning_digest: None,
        host_binding: None,
        runtime: json!({"name": "mldsa-interop"}),
        compute_attestation_extensions: Map::new(),
        effect_status: "confirmed".to_string(),
        effect_type: "inference_completion".to_string(),
        effect_irreversibility_class: Some("two_way".into()),
        effect_request_digest: Some(format!("{:064x}", 1)),
        effect_response_digest: Some(format!("{:064x}", 2)),
        effect_attestation: "gate_executed".to_string(),
        disposition_decision: "accept".to_string(),
        disposition_approver: "policy".to_string(),
        disposition_human_disposed: false,
        disposition_verdict_class: "executed".to_string(),
        chain: None,
        store_nonce: format!("{:064x}", 0x5eed_1061),
    }
}

// -- produce: SigningIdentity of any algorithm (capsule-evidence#1062) --------

fn produce_input(action_id: &str) -> capsule_evidence::produce::Input {
    use chrono::TimeZone;
    capsule_evidence::produce::Input {
        action_id: action_id.into(),
        action_type: capsule_evidence::produce::ACTION_TYPE_FYI.into(),
        operator: "example-org".into(),
        developer: "example-agent@v1".into(),
        timestamp: Some(chrono::Utc.with_ymd_and_hms(2026, 12, 21, 0, 0, 0).unwrap()),
        ..capsule_evidence::produce::Input::default()
    }
}

fn produce_seal(
    identity: capsule_evidence::produce::SigningIdentity,
) -> capsule_evidence::produce::Sealed {
    capsule_evidence::produce::seal(capsule_evidence::produce::SealInput {
        capsule: produce_input("example/produce-mldsa/1"),
        payload: Some(json!({"request": "test"})),
        agent_output: None,
        model: None,
        runtime: String::new(),
        members: None,
        identity,
    })
    .unwrap()
}

#[test]
fn a_produce_identity_signs_with_each_ml_dsa_profile() {
    use capsule_evidence::produce::{verify_envelope_with_keys, SigningIdentity};
    let (generated, key) = SigningIdentity::generate().unwrap();
    assert_eq!(generated.alg(), cosekey::ALG_MLDSA65);
    assert_eq!(generated.public_key(), key.public_key());
    for (identity, alg, kid_len) in [
        (generated, cosekey::ALG_MLDSA65, 32),
        (
            SigningIdentity::from_ml_dsa(ml65()),
            cosekey::ALG_MLDSA65,
            32,
        ),
        (
            SigningIdentity::from_ml_dsa(ml87()),
            cosekey::ALG_MLDSA87,
            32,
        ),
        (
            SigningIdentity::from_ml_dsa(ml87_cnsa()),
            cosekey::ALG_MLDSA87,
            48,
        ),
    ] {
        assert_eq!(identity.alg(), alg);
        assert_eq!(identity.key_id().len(), kid_len);
        let public = identity.public_key();
        let sealed = produce_seal(identity.clone());
        assert_eq!(protected_kid(&sealed.envelope).unwrap(), identity.key_id());
        let result =
            verify_envelope_with_keys(&sealed.capsule_id, &sealed.envelope, &[&public]).unwrap();
        assert_eq!(result.alg, alg);
        assert_eq!(result.public_key, public);
        // Without its key the envelope is unresolved, not a bad signature.
        let unresolved =
            verify_envelope_with_keys(&sealed.capsule_id, &sealed.envelope, &[]).unwrap_err();
        assert!(
            unresolved.to_string().contains("envelope_key_unresolved"),
            "{unresolved}"
        );
        // Another key resolves nothing either; an Ed25519 key is skipped.
        let other = if alg == cosekey::ALG_MLDSA87 {
            ml65().public_key().to_vec()
        } else {
            ml87().public_key().to_vec()
        };
        let ed = ed_key().verifying_key().to_bytes();
        assert!(verify_envelope_with_keys(
            &sealed.capsule_id,
            &sealed.envelope,
            &[ed.as_slice(), other.as_slice()]
        )
        .is_err());
    }
}

#[test]
fn verify_envelope_with_keys_refuses_a_key_of_no_profile_length() {
    let sealed = produce_seal(capsule_evidence::produce::SigningIdentity::from_ml_dsa(
        ml65(),
    ));
    let err = capsule_evidence::produce::verify_envelope_with_keys(
        &sealed.capsule_id,
        &sealed.envelope,
        &[&[0u8; 33]],
    )
    .unwrap_err();
    assert!(err.to_string().contains("not 33 bytes"), "{err}");
}

/// A signer of any algorithm from outside the crate, as a KMS client would
/// be: it advertises `alg`, `kid` and `cose_key` and signs with `inner`.
struct External {
    alg: i64,
    kid: Vec<u8>,
    key: cosekey::Key,
    inner: MlDsaSigningKey,
}

impl External {
    fn of(inner: MlDsaSigningKey) -> Self {
        Self {
            alg: inner.alg(),
            kid: inner.kid(),
            key: inner.cose_key(),
            inner,
        }
    }
}

impl ProducerSigner for External {
    fn alg(&self) -> i64 {
        self.alg
    }
    fn kid(&self) -> Vec<u8> {
        self.kid.clone()
    }
    fn cose_key(&self) -> cosekey::Key {
        self.key.clone()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.inner.sign(message)
    }
}

#[test]
fn an_external_ml_dsa_signer_binds_and_signs() {
    use capsule_evidence::produce::{verify_envelope_with_keys, SigningIdentity};
    let identity = SigningIdentity::from_signer(Arc::new(External::of(ml65()))).unwrap();
    let sealed = produce_seal(identity);
    verify_envelope_with_keys(&sealed.capsule_id, &sealed.envelope, &[ml65().public_key()])
        .unwrap();
    // An Ed25519 key as a ProducerSigner binds too, byte for byte the
    // from_ed25519 identity.
    let via_signer = SigningIdentity::from_signer(Arc::new(ed_key())).unwrap();
    assert_eq!(
        produce_seal(via_signer).envelope,
        produce_seal(SigningIdentity::from_ed25519(ed_key())).envelope
    );
}

#[test]
fn from_signer_refuses_an_inconsistent_signer() {
    use capsule_evidence::produce::SigningIdentity;
    let refused = |signer: External, want: &str| {
        let err = SigningIdentity::from_signer(Arc::new(signer)).unwrap_err();
        assert!(err.to_string().contains(want), "{err}");
    };
    // An algorithm outside the Producer Envelope set (ES256, -7).
    let mut signer = External::of(ml65());
    signer.alg = -7;
    refused(
        signer,
        "must use EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)",
    );
    // An ML-DSA-65 alg with an ML-DSA-87 key, and with an Ed25519 key.
    let mut signer = External::of(ml87());
    signer.alg = cosekey::ALG_MLDSA65;
    refused(signer, "does not fit COSE algorithm -49");
    let mut signer = External::of(ml65());
    signer.key = ed_key().cose_key();
    refused(signer, "does not fit COSE algorithm -49");
    // A kid that names another key, and a SHA-384 kid on ML-DSA-65.
    let mut signer = External::of(ml65());
    signer.kid = ml87().kid();
    refused(signer, "kid does not name its public key");
    let mut signer = External::of(ml65());
    signer.kid = cosekey::thumbprint(&ml65().cose_key(), cosekey::ThumbprintHash::Sha384).unwrap();
    refused(signer, "kid does not name its public key");
}

#[test]
fn an_external_signer_that_signs_with_another_key_is_refused_when_it_signs() {
    use capsule_evidence::produce::SigningIdentity;
    let mut signer = External::of(ml65());
    signer.inner = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[9u8; 32]).unwrap();
    let identity = SigningIdentity::from_signer(Arc::new(signer)).unwrap();
    let built = capsule_evidence::produce::build(produce_input("example/produce-mldsa/2")).unwrap();
    let err = capsule_evidence::produce::sign(&built, &identity).unwrap_err();
    assert!(
        err.to_string().contains("does not match public key"),
        "{err}"
    );
}

// -- the legacy ledger with ML-DSA lines (capsule-evidence#1062) --------------

fn legacy(dir: &Path, trusted: &[Vec<u8>]) -> capsule_evidence::legacy_ledger::LegacyLedger {
    let store =
        capsule_evidence::legacy_ledger::LegacyLedger::new(dir, NAMESPACE, trusted.to_vec())
            .unwrap();
    store.init().unwrap();
    store
}

/// The artifact record `put` takes for a ledger line and its statement.
fn legacy_record(line: &Value, statement: &[u8]) -> capsule_evidence_artifact::Record {
    let mut bare = line.as_object().unwrap().clone();
    let envelope = bare
        .remove("signature")
        .map(|s| hex::decode(s.as_str().unwrap()).unwrap())
        .unwrap_or_default();
    bare.remove("key_id");
    capsule_evidence_artifact::Record {
        capsule_id: line["capsule_id"].as_str().unwrap().to_string(),
        class: capsule_evidence_artifact::RecordClass::CAPSULE,
        capsule: serde_json::to_vec(&Value::Object(bare)).unwrap(),
        producer_envelope: envelope,
        artifacts: vec![capsule_evidence_artifact::Artifact {
            name: capsule_evidence::legacy_ledger::STATEMENT.to_string(),
            binding: String::new(),
            content: Some(statement.to_vec()),
            state: capsule_evidence_artifact::RetentionState::Present,
            content_sha256: String::new(),
        }],
    }
}

fn legacy_keys() -> Vec<Vec<u8>> {
    vec![
        ed_key().verifying_key().to_bytes().to_vec(),
        ml65().public_key().to_vec(),
    ]
}

#[test]
fn a_legacy_ledger_puts_reads_pads_and_reopens_ml_dsa_lines() {
    let dir = tempfile::tempdir().unwrap();
    let store = legacy(dir.path(), &legacy_keys());
    let a = local_record(30, None, &ed_key());
    store
        .put(&legacy_record(&a, &statement(&a, &ed_key(), CONTENT_TYPE)))
        .unwrap();
    let b = local_record(31, Some(a["capsule_id"].as_str().unwrap()), &ml65());
    let b_record = legacy_record(&b, &statement(&b, &ml65(), CONTENT_TYPE));
    store.put(&b_record).unwrap();
    // A second put of the same record is idempotent.
    store.put(&b_record).unwrap();
    // A padding line signed with ML-DSA, appended directly.
    let mut padding = capsule_evidence::padding::build_padding_record().unwrap();
    attach_producer_envelope(&mut padding, &ml65()).unwrap();
    store
        .append_padding(&padding, &statement(&padding, &ml65(), CONTENT_TYPE))
        .unwrap();
    assert_eq!(store.pad_to_bucket(8, &ml65(), ISSUER).unwrap(), 8);
    let got = store.get(b["capsule_id"].as_str().unwrap()).unwrap();
    assert_eq!(got.producer_envelope, b_record.producer_envelope);
    store.close();

    // Reopened under the same configuration, every line reads.
    let store = legacy(dir.path(), &legacy_keys());
    let lines: Vec<Value> = std::fs::read_to_string(capsules_path(dir.path()))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[1]["key_id"].as_str().unwrap(), key_id(&ml65()));
    for line in &lines {
        store.get(line["capsule_id"].as_str().unwrap()).unwrap();
    }
}

#[test]
fn a_legacy_ledger_whose_ml_dsa_signer_is_not_trusted_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let store = legacy(dir.path(), &legacy_keys());
    let line = local_record(32, None, &ml65());
    store
        .put(&legacy_record(
            &line,
            &statement(&line, &ml65(), CONTENT_TYPE),
        ))
        .unwrap();
    store.close();
    // Under the Ledger the line is unresolved; the adapter reports the
    // signer as untrusted, not the ledger as damaged.
    let ledger = Ledger::open_with_keys(dir.path(), counterparty_citation_keys, &[]);
    assert!(matches!(ledger, Err(LedgerError::KeyUnresolved { .. })));
    let other = vec![
        ed_key().verifying_key().to_bytes().to_vec(),
        ml87().public_key().to_vec(),
    ];
    let store =
        capsule_evidence::legacy_ledger::LegacyLedger::new(dir.path(), NAMESPACE, other).unwrap();
    assert!(matches!(
        store.init(),
        Err(capsule_evidence_artifact::ArtifactError::UntrustedSigner)
    ));
}

#[test]
fn legacy_padding_with_an_untrusted_ml_dsa_key_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = legacy(dir.path(), &legacy_keys());
    let line = local_record(33, None, &ed_key());
    store
        .put(&legacy_record(
            &line,
            &statement(&line, &ed_key(), CONTENT_TYPE),
        ))
        .unwrap();
    let err = store.pad_to_bucket(4, &ml87(), ISSUER).unwrap_err();
    assert!(
        matches!(err, capsule_evidence_artifact::ArtifactError::Invalid(_)),
        "{err}"
    );
    store.close();
    legacy(dir.path(), &legacy_keys());
    let text = std::fs::read_to_string(capsules_path(dir.path())).unwrap();
    assert_eq!(text.lines().count(), 1);
}

#[test]
fn a_legacy_put_whose_statement_has_another_signer_is_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let keys = vec![ml65().public_key().to_vec(), ml87().public_key().to_vec()];
    let store = legacy(dir.path(), &keys);
    let line = local_record(34, None, &ml65());
    let err = store
        .put(&legacy_record(
            &line,
            &statement(&line, &ml87(), CONTENT_TYPE),
        ))
        .unwrap_err();
    assert!(
        matches!(&err, capsule_evidence_artifact::ArtifactError::Invalid(why) if why.starts_with("signed statement")),
        "{err}"
    );
}

// -- verify_offline under any producer key (capsule-evidence#1062) ------------

#[test]
fn verify_offline_with_key_checks_each_algorithm() {
    use capsule_evidence::verify::{verify_offline, verify_offline_with_key};
    for signer in [&ml65() as &dyn ProducerSigner, &ml87_cnsa(), &ed_key()] {
        let line = local_record(40, None, signer);
        let cose = statement(&line, signer, CONTENT_TYPE);
        let report = verify_offline_with_key(&line, &cose, &signer.cose_key(), None);
        assert!(report.ok(), "{:?}", report.findings);
        // Another key of the same algorithm, and a key of another one.
        let other: cosekey::Key = if signer.alg() == cosekey::ALG_EDDSA {
            SigningKey::from_bytes(&[1u8; 32]).cose_key()
        } else if signer.alg() == cosekey::ALG_MLDSA65 {
            MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[2u8; 32])
                .unwrap()
                .cose_key()
        } else {
            MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA87, &[3u8; 32])
                .unwrap()
                .cose_key()
        };
        let report = verify_offline_with_key(&line, &cose, &other, None);
        assert!(!report.cose_ok && !report.ok());
        let mismatched = if signer.alg() == cosekey::ALG_EDDSA {
            ml65().cose_key()
        } else {
            ed_key().cose_key()
        };
        let report = verify_offline_with_key(&line, &cose, &mismatched, None);
        assert!(!report.cose_ok, "{:?}", report.findings);
    }
    // The Ed25519 entry point gives the same verdict as before.
    let line = local_record(41, None, &ed_key());
    let cose = statement(&line, &ed_key(), CONTENT_TYPE);
    assert!(verify_offline(&line, &cose, &ed_key().verifying_key(), None).ok());
}

// -- #1063: Go and Rust refuse producer_public_key on unsigned_capsule ---------

/// The two lines of `tests/fixtures/rust_unsigned_producer_key_record.jsonl`:
/// a Rust-sealed capsule as an `unsigned_capsule` record carrying
/// `producer_public_key`, which both languages refuse, then the same record
/// without it, which both admit.
fn unsigned_producer_key_lines() -> Vec<capsule_evidence_artifact::Record> {
    let capsule = common::seal_as_stored(&interop_input());
    let record = |key: bool| capsule_evidence_artifact::Record {
        capsule_id: capsule["capsule_id"].as_str().unwrap().to_string(),
        class: capsule_evidence_artifact::RecordClass::UNSIGNED_CAPSULE,
        capsule: serde_json::to_vec(&capsule).unwrap(),
        producer_envelope: Vec::new(),
        artifacts: if key {
            vec![capsule_evidence_artifact::Artifact {
                name: "producer_public_key".into(),
                binding: String::new(),
                content: Some(
                    MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &vector_seed("rust/interop"))
                        .unwrap()
                        .public_key()
                        .to_vec(),
                ),
                state: capsule_evidence_artifact::RetentionState::Present,
                content_sha256: String::new(),
            }]
        } else {
            Vec::new()
        },
    };
    vec![record(true), record(false)]
}

/// Writes the fixture Go's `go/artifact/rust_mldsa_interop_test.go` reads
/// when `CAPSULE_EMIT_WRITE_MLDSA_FIXTURE` is set; otherwise checks the
/// committed one is what this crate encodes, and that the Rust store refuses
/// its first line and admits its second.
#[test]
fn the_unsigned_producer_key_fixture_is_refused_here() {
    use capsule_evidence_artifact::{decode_record, encode_record, verify_with, StoreOptions};
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rust_unsigned_producer_key_record.jsonl");
    let records = unsigned_producer_key_lines();
    let text: String = records.iter().map(|r| encode_record(r) + "\n").collect();
    if std::env::var_os("CAPSULE_EMIT_WRITE_MLDSA_FIXTURE").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    let options = StoreOptions {
        admit: vec![capsule_evidence_artifact::RecordClass::UNSIGNED_CAPSULE],
        any_signer: true,
        ..StoreOptions::default()
    };
    let lines: Vec<_> = text
        .lines()
        .map(|l| decode_record(l.as_bytes()).unwrap())
        .collect();
    let refused = verify_with(&lines[0], &[], &options).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("unsigned_capsule records have no producer_public_key"),
        "{refused}"
    );
    verify_with(&lines[1], &[], &options).unwrap();
}

/// A signer that reports `first`'s key once, then `then`'s, and signs with
/// `then`: as a KMS client that rotates between calls would.
struct Rotating {
    calls: std::sync::atomic::AtomicUsize,
    first: MlDsaSigningKey,
    then: MlDsaSigningKey,
}

impl Rotating {
    fn current(&self) -> &MlDsaSigningKey {
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            &self.first
        } else {
            &self.then
        }
    }
}

impl ProducerSigner for Rotating {
    fn alg(&self) -> i64 {
        self.first.alg()
    }
    fn kid(&self) -> Vec<u8> {
        self.current().kid()
    }
    fn cose_key(&self) -> cosekey::Key {
        self.current().cose_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.then.sign(message)
    }
}

#[test]
fn legacy_padding_by_a_rotating_or_failing_signer_leaves_the_ledger_reopenable() {
    let dir = tempfile::tempdir().unwrap();
    let store = legacy(dir.path(), &legacy_keys());
    let line = local_record(35, None, &ed_key());
    store
        .put(&legacy_record(
            &line,
            &statement(&line, &ed_key(), CONTENT_TYPE),
        ))
        .unwrap();
    // Trusted ML-DSA-65 key first, then an untrusted one that signs.
    let rotating = Rotating {
        calls: Default::default(),
        first: ml65(),
        then: MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[5u8; 32]).unwrap(),
    };
    assert!(store.pad_to_bucket(4, &rotating, ISSUER).is_err());
    // A signer that reports the trusted key throughout but signs with
    // another: the ledger refuses the line it would write.
    let mut mismatched = External::of(ml65());
    mismatched.inner = MlDsaSigningKey::from_seed(cosekey::ALG_MLDSA65, &[5u8; 32]).unwrap();
    let err = store.pad_to_bucket(4, &mismatched, ISSUER).unwrap_err();
    assert!(
        matches!(err, capsule_evidence_artifact::ArtifactError::Invalid(_)),
        "{err}"
    );
    // A signer that fails is a storage error, not a damaged ledger.
    let err = store
        .pad_to_bucket(4, &FailingSigner(ml65()), ISSUER)
        .unwrap_err();
    assert!(
        matches!(err, capsule_evidence_artifact::ArtifactError::Storage(_)),
        "{err}"
    );
    store.close();
    legacy(dir.path(), &legacy_keys());
    let text = std::fs::read_to_string(capsules_path(dir.path())).unwrap();
    assert_eq!(text.lines().count(), 1);
}

// -- checkpoints signed with ML-DSA ------------------------------------------------

type MemoryLog = Arc<cll::log::memory::MemoryStore>;

fn memory_ledger() -> (MemoryLog, Ledger) {
    let artifacts: Artifacts = Arc::new(
        capsule_evidence_artifact::memory::MemoryStore::new(NAMESPACE, trusted()).unwrap(),
    );
    artifacts.init().unwrap();
    let log: MemoryLog = Arc::new(cll::log::memory::MemoryStore::new());
    let entries: Log = log.clone();
    let (ledger, _) =
        Ledger::open_stores_with_keys(entries, artifacts, counterparty_citation_keys, &all_keys())
            .unwrap();
    (log, ledger)
}

fn reload(
    log: &MemoryLog,
    signers: &[&dyn capsule_evidence::checkpoint::CheckpointSigner],
) -> Result<
    capsule_evidence::checkpoint::CheckpointState,
    capsule_evidence::checkpoint::CheckpointStateError,
> {
    capsule_evidence::checkpoint::CheckpointState::load_log(
        log.clone(),
        LOG_ID,
        capsule_evidence::checkpoint::CheckpointCadenceConfig::default(),
        signers,
    )
    .map(|(state, _)| state)
}

fn no_anchor() -> capsule_evidence::anchor::AnchorClient {
    capsule_evidence::anchor::AnchorClient::new("http://127.0.0.1:1")
}

#[test]
fn a_log_checkpointed_with_ml_dsa_reopens_and_chains_its_next_cut() {
    let (log, mut ledger) = memory_ledger();
    let a = local_record(50, None, &ed_key());
    append(&mut ledger, &a, &ed_key());
    // The first cut is Ed25519's, the next ML-DSA-65's and then ML-DSA-87's:
    // one log, signers rotating, each cut chaining to the one before.
    let mut state = reload(&log, &[&ed_key()]).unwrap();
    let first = state.reconnect(&ed_key(), &no_anchor()).unwrap().unwrap();

    let b = local_record(51, Some(a["capsule_id"].as_str().unwrap()), &ml65());
    append(&mut ledger, &b, &ml65());
    let mut state = reload(&log, &[&ed_key(), &ml65()]).unwrap();
    let second = state.reconnect(&ml65(), &no_anchor()).unwrap().unwrap();
    assert_eq!(second.prev_size, first.mmr_size);
    assert_eq!(second.prev_root, first.root);
    assert_eq!(
        second.key_id,
        capsule_evidence::checkpoint::CheckpointSigner::key_id(&ml65())
    );
    // The JSON record verifies under its key trusted for its log, not offline.
    let trusted = |log_id: &str| {
        vec![capsule_evidence::checkpoint::CheckpointTrustedKey {
            log_id: log_id.into(),
            public_key: ml65().public_key().to_vec(),
        }]
    };
    assert!(!second.verify_signature_offline());
    assert!(second.verify_signature_with_keys(&trusted(LOG_ID)));
    assert!(!second.verify_signature_with_keys(&trusted("another-log")));
    assert!(first.verify_signature_offline());

    // Reopened, the ML-DSA checkpoint is rebuilt and signed again by its own
    // key: hedged, so another signature over the same record.
    let reopened = reload(&log, &[&ml65()]).unwrap();
    let rebuilt = reopened.last_checkpoint().unwrap();
    assert_eq!(rebuilt.digest(), second.digest());
    assert_eq!(rebuilt.key_id, second.key_id);

    let c = local_record(52, Some(b["capsule_id"].as_str().unwrap()), &ml87());
    append(&mut ledger, &c, &ml87());
    let mut state = reload(&log, &[&ml65(), &ml87()]).unwrap();
    let third = state.reconnect(&ml87(), &no_anchor()).unwrap().unwrap();
    assert_eq!(third.prev_size, second.mmr_size);
    assert_eq!(third.prev_root, second.root);
    let reopened = reload(&log, &[&ml87()]).unwrap();
    assert_eq!(reopened.last_checkpoint().unwrap().digest(), third.digest());
}

#[test]
fn an_ml_dsa_checkpoint_does_not_reopen_without_its_signer() {
    let (log, mut ledger) = memory_ledger();
    let a = local_record(60, None, &ml65());
    append(&mut ledger, &a, &ml65());
    let mut state = reload(&log, &[&ml65()]).unwrap();
    state.reconnect(&ml65(), &no_anchor()).unwrap().unwrap();

    // Neither an Ed25519 key nor the other parameter set's key signs it, and
    // only its own signer's key is trusted: the stored statement is refused.
    let (ed, other) = (ed_key(), ml87());
    let unrelated: [&dyn capsule_evidence::checkpoint::CheckpointSigner; 2] = [&ed, &other];
    for signer in unrelated {
        let err = reload(&log, &[signer])
            .err()
            .expect("reopened without its signer");
        assert!(
            err.to_string()
                .contains("no trusted checkpoint key covers this ML-DSA checkpoint"),
            "{err}"
        );
    }
}

#[test]
fn a_cnsa2_key_signs_checkpoints_under_its_sha256_thumbprint() {
    use capsule_evidence::checkpoint::CheckpointSigner;
    let key = ml87_cnsa();
    let sha256 = cosekey::thumbprint(
        &capsule_evidence::cose::ProducerSigner::cose_key(&key),
        cosekey::ThumbprintHash::Sha256,
    )
    .unwrap();
    // Its envelopes name the SHA-384 thumbprint; a checkpoint's kid is 32 bytes.
    assert_ne!(capsule_evidence::cose::ProducerSigner::kid(&key), sha256);
    assert_eq!(CheckpointSigner::key_id(&key), hex::encode(&sha256));
    assert_eq!(CheckpointSigner::algorithm(&key), -50);
    assert_eq!(CheckpointSigner::public_key(&key), key.public_key());

    let (log, mut ledger) = memory_ledger();
    let a = local_record(70, None, &key);
    append(&mut ledger, &a, &key);
    let mut state = reload(&log, &[&key]).unwrap();
    let cut = state.reconnect(&key, &no_anchor()).unwrap().unwrap();
    assert_eq!(cut.key_id, hex::encode(&sha256));
    let reopened = reload(&log, &[&key]).unwrap();
    assert_eq!(reopened.last_checkpoint().unwrap().digest(), cut.digest());
}
