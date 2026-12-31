// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"reflect" //nolint:antislop // isAbsentJSONValue checks typed-nil pointers, maps, and slices on exported SealInput.Payload and SealInput.AgentOutput

	"github.com/action-state-group/agent-action-capsule/go/canonical"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	upstreamenvelope "github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/veraison/go-cose"
)

// SigningIdentity is an immutable signer, its COSE algorithm, its public key
// and the envelope kid that names the key. Keeping them together prevents
// rotation between header construction and signature creation.
type SigningIdentity struct {
	signer    cose.Signer
	algorithm cose.Algorithm
	publicKey []byte
	keyID     []byte
}

// Algorithm is the COSE algorithm the identity signs with: EdDSA (-8),
// ML-DSA-65 (-49) or ML-DSA-87 (-50).
func (i SigningIdentity) Algorithm() cose.Algorithm { return i.algorithm }

// PublicKey is a copy of the raw public key: the Ed25519 key, or the ML-DSA
// key's encoding (the AKP pub parameter).
func (i SigningIdentity) PublicKey() []byte { return bytes.Clone(i.publicKey) }

// KeyID is a copy of the envelope kid: the raw public key for EdDSA, and the
// RFC 9679 COSE Key Thumbprint of the key for ML-DSA.
func (i SigningIdentity) KeyID() []byte { return bytes.Clone(i.keyID) }

// NewEd25519SigningIdentity constructs a local Ed25519 signing identity.
func NewEd25519SigningIdentity(privateKey ed25519.PrivateKey) (SigningIdentity, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return SigningIdentity{}, fmt.Errorf("Ed25519 private key has wrong size")
	}
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, privateKey)
	if err != nil {
		return SigningIdentity{}, fmt.Errorf("create Ed25519 COSE signer: %w", err)
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return SigningIdentity{}, fmt.Errorf("derive Ed25519 public key")
	}
	return NewSigningIdentity(signer, publicKey)
}

// NewSigningIdentity binds a signer, for example one backed by a KMS or HSM, to
// its raw public key for one immutable Producer Envelope identity. The signer's
// algorithm must be EdDSA, AlgorithmMLDSA65 or AlgorithmMLDSA87, and publicKey
// must be a key of that algorithm. An ML-DSA signer signs the bytes it is given
// with pure ML-DSA and an empty context.
func NewSigningIdentity(signer cose.Signer, publicKey []byte) (SigningIdentity, error) {
	if signer == nil {
		return SigningIdentity{}, fmt.Errorf("a Producer Envelope signer is required")
	}
	identity := SigningIdentity{signer: signer, algorithm: signer.Algorithm(), publicKey: bytes.Clone(publicKey)}
	switch identity.algorithm {
	case cose.AlgorithmEdDSA:
		if len(publicKey) != ed25519.PublicKeySize {
			return SigningIdentity{}, fmt.Errorf("Ed25519 public key has wrong size")
		}
		identity.keyID = identity.publicKey
	case AlgorithmMLDSA65, AlgorithmMLDSA87:
		if _, err := mldsa.NewPublicKey(mldsaParameters(identity.algorithm), publicKey); err != nil {
			return SigningIdentity{}, fmt.Errorf("ML-DSA public key does not fit COSE algorithm %d: %w", identity.algorithm, err)
		}
		identity.keyID = cosekey.Thumbprint(identity.coseKey(), crypto.SHA256)
	default:
		return SigningIdentity{}, fmt.Errorf("producer envelope signer must use EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)")
	}
	return identity, nil
}

// coseKey is the identity's public key as the AAC verifier reads it.
func (i SigningIdentity) coseKey() cosekey.Key {
	if i.algorithm == cose.AlgorithmEdDSA {
		return cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: i.publicKey}
	}
	return cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(i.algorithm), Pub: i.publicKey}
}

// Sign creates one Producer Envelope over an already-built Capsule ID.
func Sign(built BuiltPayload, identity SigningIdentity) ([]byte, error) {
	if err := checkSignInputs(built.CapsuleID, identity); err != nil {
		return nil, err
	}
	if err := canonical.CheckJSONText(built.JSON); err != nil {
		return nil, fmt.Errorf("built Capsule: %w", err)
	}
	verified, err := VerifyCapsule(built.JSON)
	if err != nil || verified.CapsuleID == nil || *verified.CapsuleID != built.CapsuleID {
		return nil, fmt.Errorf("built Capsule does not match Capsule ID")
	}
	return signVerifiedID(built.CapsuleID, identity)
}

func checkSignInputs(capsuleID string, identity SigningIdentity) error {
	if identity.signer == nil {
		return fmt.Errorf("valid signing identity is required")
	}
	if !hexDigestPattern.MatchString(capsuleID) {
		return fmt.Errorf("capsule ID must be 64 lowercase hexadecimal characters")
	}
	return nil
}

// signVerifiedID decodes a validated 64-hex Capsule ID and signs it.
func signVerifiedID(capsuleID string, identity SigningIdentity) ([]byte, error) {
	payload, err := hex.DecodeString(capsuleID)
	if err != nil {
		return nil, fmt.Errorf("decode Capsule ID: %w", err)
	}
	return signCapsuleIDWithHex(payload, capsuleID, identity)
}

func signCapsuleID(payload []byte, identity SigningIdentity) ([]byte, error) {
	return signCapsuleIDWithHex(payload, hex.EncodeToString(payload), identity)
}

func signCapsuleIDWithHex(payload []byte, capsuleIDHex string, identity SigningIdentity) ([]byte, error) {
	protected, err := producerProtectedHeaders(identity.algorithm, identity.keyID)
	if err != nil {
		return nil, fmt.Errorf("encode Producer Envelope header: %w", err)
	}
	message := cose.NewSign1Message()
	message.Headers.RawProtected = protected
	message.Headers.Protected.SetAlgorithm(identity.algorithm)
	message.Payload = payload
	if err := message.Sign(rand.Reader, nil, identity.signer); err != nil {
		return nil, fmt.Errorf("sign Producer Envelope: %w", err)
	}
	envelope, err := message.MarshalCBOR()
	if err != nil {
		return nil, fmt.Errorf("encode Producer Envelope: %w", err)
	}
	// The self-check is the agent-action-capsule verifier, with the identity's
	// own key as the one candidate.
	result := upstreamenvelope.VerifyWithKeys(capsuleIDHex, envelope, []cosekey.Key{identity.coseKey()})
	if !result.OK {
		return nil, fmt.Errorf("producer envelope signer does not match public key: %v", result.Findings)
	}
	return envelope, nil
}

// producerProtectedHeaders returns the protected header byte string, as encoded
// in the envelope. Wire-order invariant frozen by the upstream cross-runtime
// corpus: map entries appear as content type (3), kid (4), then alg (1), with
// every CBOR item in its shortest form.
func producerProtectedHeaders(algorithm cose.Algorithm, keyID []byte) ([]byte, error) {
	alg := int64(algorithm)
	algMajor := byte(0)
	algArg := uint64(alg)
	if alg < 0 {
		algMajor = 1
		algArg = ^uint64(alg)
	}
	// Reserve 9 bytes (the maximum CBOR head size) up front so the outer
	// byte-string header is written from the exact encoded map length.
	const maxHead = 9
	out := make([]byte, maxHead, maxHead+len(ContentType)+len(keyID)+32)
	out = append(out, 0xa3, 0x03)
	out = appendCBORHead(out, 3, uint64(len(ContentType)))
	out = append(out, ContentType...)
	out = append(out, 0x04)
	out = appendCBORHead(out, 2, uint64(len(keyID)))
	out = append(out, keyID...)
	out = append(out, 0x01)
	out = appendCBORHead(out, algMajor, algArg)

	var head [maxHead]byte
	h := appendCBORHead(head[:0], 2, uint64(len(out)-maxHead))
	start := maxHead - len(h)
	copy(out[start:maxHead], h)
	return out[start:], nil
}

func appendCBORHead(dst []byte, major byte, n uint64) []byte {
	prefix := major << 5
	switch {
	case n <= 23:
		return append(dst, prefix|byte(n))
	case n <= 0xff:
		return append(dst, prefix|24, byte(n))
	case n <= 0xffff:
		return append(dst, prefix|25, byte(n>>8), byte(n))
	case n <= 0xffffffff:
		return append(dst, prefix|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		return append(dst, prefix|27,
			byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32),
			byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}

// Seal digest-commits caller-owned JSON, builds one signature-free Capsule,
// and attaches one Producer Envelope. It delegates canonicalization to
// DigestJSON and Build or BuildComposition, and signs the already-verified
// BuiltPayload directly.
func Seal(input SealInput) (Result, error) {
	if input.Capsule.Model != nil || input.Capsule.Compute != nil {
		return Result{}, fmt.Errorf("SealInput model and compute metadata must use Model and Runtime fields")
	}

	capsule := input.Capsule
	capsule.Model = input.Model
	if input.SaltInput && (input.Members != nil || isAbsentJSONValue(input.Payload)) {
		return Result{}, fmt.Errorf("SaltInput needs a payload on a regular Capsule")
	}
	if input.SaltOutput && (input.Members != nil || isAbsentJSONValue(input.AgentOutput)) {
		return Result{}, fmt.Errorf("SaltOutput needs an agent output on a regular Capsule")
	}
	var inputPair, outputPair *SaltedPair
	var built BuiltPayload
	var err error
	if input.Members != nil {
		if !isAbsentJSONValue(input.Payload) || !isAbsentJSONValue(input.AgentOutput) {
			return Result{}, fmt.Errorf("composition Seal must not include payload or agent output")
		}
		if input.Capsule.ComputeMembers != nil {
			return Result{}, fmt.Errorf("composition Seal must not include compute members")
		}
		if input.Runtime != "" {
			capsule.Compute = &ComputeAttestation{Runtime: input.Runtime}
		}
		built, err = BuildComposition(capsule, input.Members...)
	} else {
		compute := &ComputeAttestation{Runtime: input.Runtime}
		if !isAbsentJSONValue(input.Payload) {
			if input.SaltInput {
				inputPair, compute.AgentInputDigest, err = commitSaltedPair(input.Payload)
				compute.AgentInputCommitment = CommitmentSaltedPair
			} else {
				compute.AgentInputDigest, err = DigestJSON(input.Payload)
			}
			if err != nil {
				return Result{}, fmt.Errorf("digest agent input: %w", err)
			}
		}
		if !isAbsentJSONValue(input.AgentOutput) {
			if input.SaltOutput {
				outputPair, compute.AgentOutputDigest, err = commitSaltedPair(input.AgentOutput)
				compute.AgentOutputCommitment = CommitmentSaltedPair
			} else {
				compute.AgentOutputDigest, err = DigestJSON(input.AgentOutput)
			}
			if err != nil {
				return Result{}, fmt.Errorf("digest agent output: %w", err)
			}
		}
		if hasComputeAttestation(compute) {
			capsule.Compute = compute
		}
		built, err = Build(capsule)
	}
	if err != nil {
		return Result{}, err
	}
	if err := checkSignInputs(built.CapsuleID, input.Identity); err != nil {
		return Result{}, err
	}
	envelope, err := signVerifiedID(built.CapsuleID, input.Identity)
	if err != nil {
		return Result{}, err
	}
	return Result{CapsuleID: built.CapsuleID, Payload: built.JSON, Envelope: envelope,
		AgentInputPair: inputPair, AgentOutputPair: outputPair}, nil
}

func isAbsentJSONValue(value any) bool {
	if value == nil {
		return true
	}
	switch reflected := reflect.ValueOf(value); reflected.Kind() {
	case reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	}
	return false
}
