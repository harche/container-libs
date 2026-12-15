package signature

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/opencontainers/go-digest"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifiedAttestationIdentity(t *testing.T) {
	const predicate = "https://example.com/image-approval/v1"
	const repo = "registry.example.com/team/app"
	d := digest.FromString("test manifest")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keys := []crypto.PublicKey{key.Public()}
	makeBundle := func(body map[string]any, names ...string) []byte {
		t.Helper()
		var subjects []map[string]any
		for _, name := range names {
			subjects = append(subjects, map[string]any{"name": name, "digest": map[string]string{"sha256": d.Encoded()}})
		}
		data, err := json.Marshal(map[string]any{
			"_type": "https://in-toto.io/Statement/v0.1", "subject": subjects,
			"predicateType": predicate, "predicate": body,
		})
		require.NoError(t, err)
		const mediaType = "application/vnd.in-toto+json"
		hash := sha256.Sum256(dsse.PAE(mediaType, data))
		sig, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
		require.NoError(t, err)
		payload, err := json.Marshal(map[string]any{
			"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "test"}},
			"dsseEnvelope": map[string]any{
				"payloadType": mediaType, "payload": data, "signatures": []map[string][]byte{{"sig": sig}},
			},
		})
		require.NoError(t, err)
		return payload
	}
	valid := makeBundle(map[string]any{}, repo)
	id, err := verifiedAttestationIdentity(valid, []crypto.PublicKey{other.Public(), key.Public()}, d, predicate, "")
	require.NoError(t, err)
	require.Equal(t, repo+"@"+d.String(), id)
	testImageAndSig(t, NewPRMMatchRepoDigestOrExact(), id, id, true)
	testImageAndSig(t, NewPRMMatchRepoDigestOrExact(), repo+":latest", id, false)
	testImageAndSig(t, NewPRMMatchRepository(), repo+":v1", id, true)
	testImageAndSig(t, NewPRMMatchRepository(), "registry.example.com/team/other:v1", id, false)
	remap, err := NewPRMRemapIdentity("mirror.example.com", "registry.example.com")
	require.NoError(t, err)
	testImageAndSig(t, remap, "mirror.example.com/team/app@"+d.String(), id, true)

	const field = "docker-reference"
	tagged := makeBundle(map[string]any{field: repo + ":v1"}, repo)
	ref, err := verifiedAttestationIdentity(tagged, keys, d, predicate, field)
	require.NoError(t, err)
	require.Equal(t, repo+":v1", ref)
	testImageAndSig(t, NewPRMMatchRepoDigestOrExact(), repo+":v1", ref, true)
	testImageAndSig(t, NewPRMMatchRepoDigestOrExact(), repo+":v2", ref, false)
	testImageAndSig(t, NewPRMMatchRepoDigestOrExact(), id, ref, true)
	testImageAndSig(t, remap, "mirror.example.com/team/app:v1", ref, true)
	testImageAndSig(t, remap, "mirror.example.com/team/app:v2", ref, false)
	_, err = verifiedAttestationIdentity(valid, keys, d, predicate, field)
	require.Error(t, err)
	for _, claim := range []any{nil, 1, "", "app:v1", repo, id, repo + ":v1@" + d.String(), "registry.example.com/team/other:v1"} {
		payload := makeBundle(map[string]any{field: claim}, repo)
		_, err := verifiedAttestationIdentity(payload, keys, d, predicate, field)
		assert.Error(t, err, "claim %v", claim)
	}

	for i, tc := range []struct {
		payload   []byte
		keys      []crypto.PublicKey
		digest    digest.Digest
		predicate string
	}{
		{valid, keys, d, "https://example.com/other"},
		{valid, keys, digest.FromString("another manifest"), predicate},
		{valid, []crypto.PublicKey{other.Public()}, d, predicate},
		{makeBundle(map[string]any{}, ""), keys, d, predicate},
		{makeBundle(map[string]any{}, repo, repo), keys, d, predicate},
		{[]byte("{}"), keys, d, predicate},
	} {
		_, err := verifiedAttestationIdentity(tc.payload, tc.keys, tc.digest, tc.predicate, "")
		assert.Error(t, err, "case %d", i)
	}
}
