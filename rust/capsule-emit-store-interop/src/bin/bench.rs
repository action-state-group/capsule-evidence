// SPDX-License-Identifier: Apache-2.0
//! The Rust side of `bench/` (`bench/README.md`): `bench DIR OP SECONDS`.

use agent_action_capsule::bundle::{decode_fragment, verify_bundle_strict, StrictOptions};
use agent_action_capsule::canonical::json_digest;
use agent_action_capsule::disclosure::{self, EnvelopeResult};
use agent_action_capsule::verify::{self, VerificationResult};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use capsule_evidence::produce::{self, Input, SealInput, SigningIdentity};
use capsule_evidence_store::bundle::verify_bundle;
use ed25519_dalek::SigningKey;
use serde_json::{json, Map, Value};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
/// An operation over a whole book. `answers` is what every language must give; a
/// verifier's answer starts with its verdict. `sample` times the operation once.
struct Operation {
    answers: Box<dyn Fn() -> Result<Vec<String>>>,
    sample: Box<dyn Fn() -> Result<Duration>>,
}

/// `one` on every one of `items`; `answer` describes what it returned. The
/// producer and the envelope builder take their input by value, so each sample
/// gets copies made before its clock starts.
fn each<T: Clone + 'static, R: 'static>(
    items: Vec<T>,
    one: impl Fn(T) -> Result<R> + 'static,
    answer: impl Fn(R) -> Result<String> + 'static,
) -> Operation {
    let (items, one) = (Rc::new(items), Rc::new(one));
    let (timed_items, timed_one) = (items.clone(), one.clone());
    Operation {
        answers: Box::new(move || {
            items
                .iter()
                .map(|item| answer(one(item.clone())?))
                .collect()
        }),
        sample: Box::new(move || {
            let copies = timed_items.as_ref().clone();
            let start = Instant::now();
            for item in copies {
                std::hint::black_box(timed_one(item)?);
            }
            Ok(start.elapsed())
        }),
    }
}

fn verdict(ok: bool) -> &'static str {
    if ok {
        "VALID"
    } else {
        "INVALID"
    }
}

fn class_one_answer(result: &VerificationResult) -> Result<String> {
    let id = result.capsule_id.as_ref().ok_or("a Capsule has no ID")?;
    Ok(format!("{} {id}", verdict(result.ok)))
}

fn envelope_answer(result: EnvelopeResult) -> Result<String> {
    let findings = result.disclosure_findings.iter();
    let mut findings: Vec<String> = findings
        .map(|f| format!("{}={}", f.member, f.code))
        .collect();
    findings.sort();
    let capsule = class_one_answer(&result.capsule_result)?;
    Ok(format!(
        "{} {capsule} {}",
        verdict(result.ok()),
        findings.join(" ")
    ))
}

fn read_lines(dir: &Path, name: &str) -> Result<Vec<Vec<u8>>> {
    let text = std::fs::read_to_string(dir.join(name))?;
    Ok(text.lines().map(|line| line.into()).collect())
}

/// A refusal as an error: not every one of the crates' types is one.
fn refusal(e: impl std::fmt::Debug) -> Box<dyn std::error::Error> {
    format!("{e:?}").into()
}

fn seal(payload: Value, identity: &SigningIdentity) -> Result<String> {
    let sealed = produce::seal(SealInput {
        capsule: Input {
            action_id: "bench/1".into(),
            action_type: produce::ACTION_TYPE_FYI.into(),
            operator: "bench-org".into(),
            developer: "bench-agent@v1".into(),
            timestamp: chrono::DateTime::from_timestamp(1_767_323_045, 0),
            ..Default::default()
        },
        payload: Some(payload),
        agent_output: None,
        model: None,
        runtime: String::new(),
        members: None,
        identity: identity.clone(),
    });
    Ok(sealed.map_err(refusal)?.capsule_id)
}

fn decode_envelope(line: &[u8]) -> Result<(Value, Map<String, Value>)> {
    let Value::Object(mut envelope) = verify::decode_capsule_json(line).map_err(refusal)? else {
        return Err("an envelope is not an object".into());
    };
    match (envelope.remove("capsule"), envelope.remove("disclosures")) {
        (Some(capsule), Some(Value::Object(disclosures))) => Ok((capsule, disclosures)),
        _ => Err("a line of envelopes.jsonl is not a Disclosure Envelope".into()),
    }
}

/// Reads what `op` needs of the book in `dir`; `None` for an operation this
/// program does not have.
fn prepare(dir: &Path, op: &str) -> Result<Option<Operation>> {
    Ok(Some(match op {
        "seal" => {
            let identity = SigningIdentity::from_ed25519(SigningKey::from_bytes(&[1; 32]));
            let mut payloads = Vec::new();
            for line in read_lines(dir, "payloads.jsonl")? {
                let payload = produce::decode_payload(&line).map_err(refusal)?;
                payloads.push(Value::Object(payload));
            }
            each(payloads, move |p| seal(p, &identity), Ok)
        }
        "verify_records" => each(
            read_lines(dir, "records.jsonl")?,
            |line| produce::verify_capsule(&line).map_err(refusal),
            |result| class_one_answer(&result),
        ),
        "verify_bundle" => each(
            vec![std::fs::read(dir.join("bundle.json"))?],
            |data| {
                let value = decode_fragment(&URL_SAFE_NO_PAD.encode(data)).map_err(refusal)?;
                Ok(verify_bundle_strict(&value, &StrictOptions::default()))
            },
            |result| Ok(result.verdict().to_string()),
        ),
        "verify_store_bundle" => each(
            vec![std::fs::read(dir.join("bundle.json"))?],
            |data| verify_bundle(&data).map_err(refusal),
            |result| {
                let ok = result.fully_verified().is_ok();
                Ok(format!("{} {}", verdict(ok), result.digest))
            },
        ),
        "disclose" => {
            let lines = read_lines(dir, "envelopes.jsonl")?;
            let given: Result<Vec<_>> = lines.iter().map(|line| decode_envelope(line)).collect();
            each(
                given?,
                |(capsule, disclosures)| disclosure::build(capsule, disclosures).map_err(refusal),
                |envelope| json_digest(&envelope).map_err(refusal),
            )
        }
        "verify_disclosures" => each(
            read_lines(dir, "envelopes.jsonl")?,
            |line| {
                let envelope = verify::decode_capsule_json(&line).map_err(refusal)?;
                Ok(disclosure::verify_envelope(&envelope))
            },
            envelope_answer,
        ),
        _ => return Ok(None),
    }))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let [_, dir, op, seconds] = args.as_slice() else {
        return Err("usage: bench DIR OP SECONDS".into());
    };
    let Some(operation) = prepare(Path::new(dir), op)? else {
        println!("{}", json!({"unsupported": true}));
        return Ok(());
    };
    let seconds: f64 = seconds.parse()?;
    let answers = (operation.answers)()?; // also the warm-up
    let mut samples = Vec::new();
    let began = Instant::now();
    while samples.len() < 10 || began.elapsed().as_secs_f64() < seconds {
        samples.push((operation.sample)()?.as_nanos() as u64);
    }
    println!("{}", json!({"samples_ns": samples, "answers": answers}));
    Ok(())
}
