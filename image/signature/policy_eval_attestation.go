package signature

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/opencontainers/go-digest"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	sigstoresig "github.com/sigstore/sigstore/pkg/signature"
	"go.podman.io/image/v5/docker/reference"
	"go.podman.io/image/v5/internal/private"
	"go.podman.io/image/v5/internal/signature"
	"go.podman.io/image/v5/manifest"
)

// verifyAttestation requires an explicit approval predicate. It never falls back
// to simple signing or treats other attestations as authorization to run an image.
func (pr *prSigstoreSigned) verifyAttestation(ctx context.Context, image private.UnparsedImage) (bool, error) {
	src, ok := image.(interface {
		UntrustedSigstoreBundles(context.Context) ([]signature.Signature, error)
	})
	if !ok {
		return false, PolicyRequirementError("image does not support Sigstore bundle discovery")
	}
	trust, err := pr.prepareTrustRoot()
	if err != nil {
		return false, err
	}
	m, _, err := image.Manifest(ctx)
	if err != nil {
		return false, err
	}
	d, err := manifest.Digest(m)
	if err != nil {
		return false, err
	}
	bundles, err := src.UntrustedSigstoreBundles(ctx)
	if err != nil {
		return false, err
	}
	var lastErr error
	for _, candidate := range bundles {
		sig, ok := candidate.(signature.Sigstore)
		if !ok || sig.UntrustedMIMEType() != signature.SigstoreBundleMIMEType {
			continue
		}
		name, err := verifiedAttestationIdentity(sig.UntrustedPayload(), trust.publicKeys, d, pr.AttestationPredicateType, pr.AttestationIdentity)
		if err != nil {
			lastErr = err
			continue
		}
		if pr.SignedIdentity.matchesDockerReference(image, name) {
			return true, nil
		}
		lastErr = fmt.Errorf("attested identity %q is not accepted", name)
	}
	if lastErr != nil {
		return false, PolicyRequirementError(fmt.Sprintf("no acceptable attestation: %v", lastErr))
	}
	return false, PolicyRequirementError("no Sigstore v0.3 attestation bundle found")
}

// verifiedAttestationIdentity binds the name and digest from the same signed subject.
// An optional tagged reference must be signed in the same statement and name that repository.
func verifiedAttestationIdentity(payload []byte, keys []crypto.PublicKey, d digest.Digest, predicate, identityField string) (string, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(payload); err != nil {
		return "", err
	}
	if b.GetMediaType() != signature.SigstoreBundleMIMEType || b.GetDsseEnvelope() == nil || b.GetVerificationMaterial().GetPublicKey() == nil {
		return "", errors.New("expected a public-key DSSE bundle")
	}
	rawDigest, err := hex.DecodeString(d.Encoded())
	if err != nil {
		return "", err
	}
	policy := verify.NewPolicy(verify.WithArtifactDigest(d.Algorithm().String(), rawDigest), verify.WithKey())
	var lastErr error
	for _, key := range keys {
		verifier, err := attestationVerifier(key)
		if err != nil {
			return "", err
		}
		result, err := verifier.Verify(&b, policy)
		if err != nil {
			lastErr = err
			continue
		}
		stmt := result.Statement
		if stmt == nil || (stmt.GetType() != "https://in-toto.io/Statement/v0.1" && stmt.GetType() != "https://in-toto.io/Statement/v1") {
			return "", errors.New("expected an in-toto statement")
		}
		if predicate == "" || stmt.GetPredicateType() != predicate {
			return "", fmt.Errorf("unexpected attestation predicate %q", stmt.GetPredicateType())
		}
		if len(stmt.Subject) != 1 || stmt.Subject[0].GetDigest()[d.Algorithm().String()] != d.Encoded() {
			return "", errors.New("expected one subject for the verified manifest")
		}
		repo, err := reference.ParseNamed(stmt.Subject[0].GetName())
		if err != nil || !reference.IsNameOnly(repo) {
			return "", errors.New("expected a signed, fully qualified repository name")
		}
		if identityField != "" {
			claim := stmt.GetPredicate().GetFields()[identityField].GetStringValue()
			ref, err := reference.ParseNamed(claim)
			if err != nil {
				return "", fmt.Errorf("missing or invalid signed %s", identityField)
			}
			if _, tagged := ref.(reference.NamedTagged); !tagged {
				return "", fmt.Errorf("signed %s must include a tag", identityField)
			}
			if _, digested := ref.(reference.Digested); digested || ref.Name() != repo.Name() {
				return "", fmt.Errorf("signed %s must be a tag in the subject repository", identityField)
			}
			return ref.String(), nil
		}
		identity, err := reference.WithDigest(repo, d)
		if err != nil {
			return "", err
		}
		return identity.String(), nil
	}
	if lastErr == nil {
		lastErr = errors.New("no attestation verification keys")
	}
	return "", lastErr
}

// attestationVerifier uses only the policy's key, never a key supplied by the bundle.
func attestationVerifier(key crypto.PublicKey) (*verify.Verifier, error) {
	v, err := sigstoresig.LoadDefaultVerifier(key)
	if err != nil {
		return nil, err
	}
	trusted := root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
		return root.NewExpiringKey(v, time.Time{}, time.Time{}), nil
	})
	return verify.NewVerifier(trusted, verify.WithCurrentTime())
}
