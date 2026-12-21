//! A checkpoint signed by checkpointed-local-log's Go ML-DSA signer
//! (`checkpoint.NewMLDSASigner`, ML-DSA-65 and ML-DSA-87) reads under its
//! public key trusted for its log id, and under nothing else. The fixture and
//! its generator are in `tests/fixtures/go-mldsa-checkpoint/`.

use capsule_evidence_store::substrate::{checkpoint_from_statement, TrustedCheckpointKey};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/go-mldsa-checkpoint/checkpoints.json");

struct Signed {
    name: String,
    public_key: Vec<u8>,
    key_id: String,
    mmr_size: u64,
    root: String,
    statement: Vec<u8>,
}

fn fixtures() -> (String, String, Vec<Signed>) {
    let v: Value = serde_json::from_str(FIXTURE).unwrap();
    let text = |v: &Value, k: &str| v[k].as_str().unwrap().to_string();
    let signed = v["fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| Signed {
            name: text(f, "name"),
            public_key: hex::decode(text(f, "public_key_hex")).unwrap(),
            key_id: text(f, "key_id"),
            mmr_size: f["mmr_size"].as_u64().unwrap(),
            root: text(f, "root"),
            statement: hex::decode(text(f, "checkpoint_cose_hex")).unwrap(),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        signed.len(),
        2,
        "one ML-DSA-65 and one ML-DSA-87 checkpoint"
    );
    (text(&v, "log_id"), text(&v, "timestamp"), signed)
}

fn trusted(log_id: &str, public_key: &[u8]) -> Vec<TrustedCheckpointKey> {
    vec![TrustedCheckpointKey {
        log_id: log_id.to_string(),
        public_key: public_key.to_vec(),
    }]
}

#[test]
fn a_go_signed_ml_dsa_checkpoint_reads_under_its_trusted_key() {
    let (log_id, timestamp, signed) = fixtures();
    for s in &signed {
        let cp = checkpoint_from_statement(&s.statement, &trusted(&log_id, &s.public_key))
            .unwrap_or_else(|| panic!("{}: refused under its own key", s.name));
        assert_eq!(cp.log_id, log_id, "{}", s.name);
        assert_eq!(cp.mmr_size, s.mmr_size, "{}", s.name);
        assert_eq!(cp.root, s.root, "{}", s.name);
        assert_eq!(
            cp.key_id, s.key_id,
            "{}: the kid is the key's thumbprint",
            s.name
        );
        assert_eq!(cp.timestamp, timestamp, "{}", s.name);
        assert_eq!(cp.prev_size, 0, "{}", s.name);
    }
}

#[test]
fn a_go_signed_ml_dsa_checkpoint_is_refused_without_its_key() {
    let (log_id, _, signed) = fixtures();
    let (m65, m87) = (&signed[0], &signed[1]);
    for s in &signed {
        assert!(
            checkpoint_from_statement(&s.statement, &[]).is_none(),
            "{}: read with no trusted key",
            s.name
        );
        assert!(
            checkpoint_from_statement(&s.statement, &trusted("another-log", &s.public_key))
                .is_none(),
            "{}: read under its key trusted for another log",
            s.name
        );
    }
    // The other parameter set's key (made from the same seed) is another key.
    assert!(
        checkpoint_from_statement(&m65.statement, &trusted(&log_id, &m87.public_key)).is_none()
    );
    assert!(
        checkpoint_from_statement(&m87.statement, &trusted(&log_id, &m65.public_key)).is_none()
    );
}

#[test]
fn a_tampered_go_signed_ml_dsa_checkpoint_is_refused() {
    let (log_id, _, signed) = fixtures();
    for s in &signed {
        // The last byte is the signature's.
        let mut tampered = s.statement.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert!(
            checkpoint_from_statement(&tampered, &trusted(&log_id, &s.public_key)).is_none(),
            "{}: a changed signature still reads",
            s.name
        );
    }
}
