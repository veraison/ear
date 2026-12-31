// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package ear

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/eat"
	"github.com/veraison/go-cose"
)

// JWK Set and COSE_KeySet from the draft-ietf-rats-ear-06 examples
const testJWKSet = `{
	"keys": [
		{
			"kty": "EC",
			"crv": "P-256",
			"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			"y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
			"kid": "wrap-1",
			"alg": "ECDH-ES+A256KW"
		}
	]
}`

var (
	testCOSEKeyX, _ = hex.DecodeString("30a0424cd21c2944838a2d75c92b37e76ea20d9f00893a3b4eee8a3c0aafec3e")
	testCOSEKeyY, _ = hex.DecodeString("e04b65e92456d9888b52b379bdfbd51ee869ef1f0fc65b6659695b6cce081723")

	// [{1: 2, -1: 1, -2: h'30a0...', -3: h'e04b...', 2: h'7772617031', 3: -31}]
	testCOSEKeySetCBOR = mustHex(
		"81a6" +
			"0102" + // kty: EC2
			"02" + "45" + "7772617031" + // kid: "wrap1"
			"03" + "381e" + // alg: -31 (ECDH-ES+A256KW)
			"2001" + // crv: P-256
			"215820" + "30a0424cd21c2944838a2d75c92b37e76ea20d9f00893a3b4eee8a3c0aafec3e" + // x
			"225820" + "e04b65e92456d9888b52b379bdfbd51ee869ef1f0fc65b6659695b6cce081723", // y
	)
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func testCOSEKey() cose.Key {
	return cose.Key{
		Type:      cose.KeyTypeEC2,
		ID:        []byte("wrap1"),
		Algorithm: cose.AlgorithmECDHESA256KW,
		Params: map[any]any{
			cose.KeyLabelEC2Curve: cose.CurveP256,
			cose.KeyLabelEC2X:     testCOSEKeyX,
			cose.KeyLabelEC2Y:     testCOSEKeyY,
		},
	}
}

func TestSecretWrappingKeys_JWKSet(t *testing.T) {
	var keys SecretWrappingKeys
	require.NoError(t, json.Unmarshal([]byte(testJWKSet), &keys))
	require.Nil(t, keys.COSEKeySet)
	assert.Equal(t, 1, keys.JWKSet.Len())

	data, err := json.Marshal(keys)
	require.NoError(t, err)
	assert.JSONEq(t, testJWKSet, string(data))

	_, err = em.Marshal(keys)
	assert.ErrorContains(t, err, "a JWK Set cannot be serialized as CBOR")

	assert.Equal(t, 1, keys.WrappingKeys().JWKSet.Len())
}

func TestSecretWrappingKeys_COSEKeySet(t *testing.T) {
	var keys SecretWrappingKeys
	require.NoError(t, dm.Unmarshal(testCOSEKeySetCBOR, &keys))
	require.Nil(t, keys.JWKSet)
	assert.Equal(t, []cose.Key{testCOSEKey()}, keys.COSEKeySet)

	data, err := em.Marshal(keys)
	require.NoError(t, err)
	assert.Equal(t, testCOSEKeySetCBOR, data)

	_, err = json.Marshal(keys)
	assert.ErrorContains(t, err, "a COSE_KeySet cannot be serialized as JSON")

	assert.Equal(t, keys.COSEKeySet, keys.WrappingKeys().COSEKeySet)
}

func TestSecretWrappingKeys_Validate(t *testing.T) {
	for _, tc := range []struct {
		title string
		input string
		err   string
	}{
		{"empty", `{"keys":[]}`, "empty JWK Set"},
		{"symmetric", `{"keys":[{"kty":"oct","k":"AAAA"}]}`, "key 0: symmetric key"},
		{
			"private",
			`{"keys":[{"kty":"EC","crv":"P-256",
				"x":"usWxHK2PmfnHKwXPS54m0kTcGJ90UiglWiGahtagnv8",
				"y":"IBOL-C3BttVivg-lSreASjpkttcsz-1rb7btKLv8EX4",
				"d":"V8kgd2ZBRuh2dgyVINBUqpPDr7BOMGcF22CQMIUHtNM"}]}`,
			"key 0: private key",
		},
		{"not a set", `[]`, "JWK Set: "},
	} {
		t.Run(tc.title, func(t *testing.T) {
			var keys SecretWrappingKeys
			assert.ErrorContains(t, json.Unmarshal([]byte(tc.input), &keys), tc.err)
		})
	}

	set, err := jwk.Parse([]byte(testJWKSet))
	require.NoError(t, err)
	key, _ := set.Key(0)
	require.NoError(t, key.Set("dp", "AAAA"))
	assert.EqualError(t, SecretWrappingKeys{JWKSet: set}.Validate(), `key 0: private key parameter "dp"`)

	assert.EqualError(t, SecretWrappingKeys{}.Validate(), "no keys")
	assert.EqualError(t, SecretWrappingKeys{JWKSet: jwk.NewSet(), COSEKeySet: []cose.Key{}}.Validate(), "both JWK Set and COSE_KeySet set")
	assert.EqualError(t, SecretWrappingKeys{COSEKeySet: []cose.Key{}}.Validate(), "empty COSE_KeySet")

	private := testCOSEKey()
	private.Params[cose.KeyLabelEC2D] = testCOSEKeyX
	assert.EqualError(t, SecretWrappingKeys{COSEKeySet: []cose.Key{private}}.Validate(), "key 0: private key parameter -4")

	rsa := cose.Key{Type: coseKeyTypeRSA, Params: map[any]any{int64(-1): []byte{1}, int64(-2): []byte{1}, int64(-3): []byte{1}}}
	assert.EqualError(t, SecretWrappingKeys{COSEKeySet: []cose.Key{rsa}}.Validate(), "key 0: private key parameter -3")

	symmetric := *cose.NewKeySymmetric([]byte{1})
	assert.EqualError(t, SecretWrappingKeys{COSEKeySet: []cose.Key{symmetric}}.Validate(), "key 0: symmetric key")
	assert.EqualError(t, SecretWrappingKeys{COSEKeySet: []cose.Key{{}}}.Validate(), "key 0: kty: missing")

	var keys SecretWrappingKeys
	// [{4: [], -1: h'00'}]
	assert.EqualError(t, dm.Unmarshal(mustHex("81a20480204100"), &keys), "COSE_KeySet: kty: missing")
	// [{1: 2, -1: 1, -2: h'01', -3: h'01'}]
	assert.ErrorContains(t, dm.Unmarshal(mustHex("81a401022001214101224101"), &keys), "COSE_KeySet: invalid key")
	// [{1: 4, -1: h'00'}]
	assert.EqualError(t, dm.Unmarshal(mustHex("81a20104204100"), &keys), "key 0: symmetric key")
	assert.EqualError(t, dm.Unmarshal(mustHex("80"), &keys), "empty COSE_KeySet")
	assert.ErrorContains(t, dm.Unmarshal(mustHex("a0"), &keys), "COSE_KeySet: ")
}

func TestSecretWrappingKeys_COSEKeyTypes(t *testing.T) {
	x25519 := mustHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

	for _, tc := range []struct {
		title string
		key   map[any]any
	}{
		{"OKP X25519 with ECDH alg", map[any]any{1: 1, 3: -25, -1: 4, -2: x25519}},
		{"OKP X25519 with key_ops", map[any]any{1: 1, 4: []any{7}, -1: 4, -2: x25519}},
		{"RSA", map[any]any{1: 3, -1: []byte{1}, -2: []byte{1, 0, 1}}},
		{"AKP", map[any]any{1: 7, -1: []byte{1}}},
	} {
		t.Run(tc.title, func(t *testing.T) {
			data, err := em.Marshal([]any{tc.key})
			require.NoError(t, err)

			var keys SecretWrappingKeys
			require.NoError(t, dm.Unmarshal(data, &keys))

			encoded, err := em.Marshal(keys)
			require.NoError(t, err)
			assert.Equal(t, data, encoded)
		})
	}
}

func TestSecretWrappingKeys_WrappingKeys(t *testing.T) {
	set, err := jwk.Parse([]byte(`{"keys":[
		{"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","key_ops":["deriveKey"]},
		{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","key_ops":["verify"]},
		{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","alg":"ES256"},
		{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}
	]}`))
	require.NoError(t, err)

	wrapping := SecretWrappingKeys{JWKSet: set}.WrappingKeys()
	require.Equal(t, 1, wrapping.JWKSet.Len())
	key, _ := wrapping.JWKSet.Key(0)
	crv, _ := key.Field("crv")
	assert.Equal(t, "X25519", crv.(interface{ String() string }).String())

	coseKeys := []cose.Key{
		testCOSEKey(),
		{Type: cose.KeyTypeOKP, Ops: []cose.KeyOp{cose.KeyOpDeriveBits}},
		{Type: cose.KeyTypeEC2, Algorithm: cose.AlgorithmES256},
		{Type: cose.KeyTypeEC2},
	}
	assert.Equal(t, coseKeys[:2], SecretWrappingKeys{COSEKeySet: coseKeys}.WrappingKeys().COSEKeySet)
}

func TestSecretWrappingKeysFromAny(t *testing.T) {
	var jsonValue map[string]any
	require.NoError(t, json.Unmarshal([]byte(testJWKSet), &jsonValue))

	keys, err := SecretWrappingKeysFromAny(jsonValue)
	require.NoError(t, err)
	assert.Equal(t, 1, keys.JWKSet.Len())

	keys, err = SecretWrappingKeysFromAny(keys.JWKSet)
	require.NoError(t, err)
	assert.Equal(t, 1, keys.JWKSet.Len())

	keys, err = SecretWrappingKeysFromAny(keys)
	require.NoError(t, err)
	assert.Equal(t, 1, keys.JWKSet.Len())

	keys, err = SecretWrappingKeysFromAny(*keys)
	require.NoError(t, err)
	assert.Equal(t, 1, keys.JWKSet.Len())

	var cborValue []any
	require.NoError(t, dm.Unmarshal(testCOSEKeySetCBOR, &cborValue))

	keys, err = SecretWrappingKeysFromAny(cborValue)
	require.NoError(t, err)
	assert.Equal(t, []cose.Key{testCOSEKey()}, keys.COSEKeySet)

	keys, err = SecretWrappingKeysFromAny(keys.COSEKeySet)
	require.NoError(t, err)
	assert.Equal(t, []cose.Key{testCOSEKey()}, keys.COSEKeySet)

	_, err = SecretWrappingKeysFromAny((*SecretWrappingKeys)(nil))
	assert.EqualError(t, err, "nil pointer")

	_, err = SecretWrappingKeysFromAny(map[string]any{"keys": 1})
	assert.ErrorContains(t, err, "JWK Set: ")

	_, err = SecretWrappingKeysFromAny([]any{1})
	assert.ErrorContains(t, err, "COSE_KeySet: ")

	_, err = SecretWrappingKeysFromAny(1)
	assert.EqualError(t, err, "expected a JWK Set or a COSE_KeySet, got int")
}

func TestAppraisal_SecretWrappingKeys(t *testing.T) {
	var jsonKeys SecretWrappingKeys
	require.NoError(t, json.Unmarshal([]byte(testJWKSet), &jsonKeys))

	appraisal := &Appraisal{
		Status:             TrustTierAffirming,
		SecretWrappingKeys: &jsonKeys,
		Extensions:         NewExtensions(),
	}

	data, err := json.Marshal(appraisal)
	require.NoError(t, err)

	var fromJSON Appraisal
	require.NoError(t, json.Unmarshal(data, &fromJSON))
	again, err := json.Marshal(&fromJSON)
	require.NoError(t, err)
	assert.JSONEq(t, string(data), string(again))

	var claims map[string]any
	require.NoError(t, json.Unmarshal(data, &claims))
	fromAny, err := AppraisalFromAny(claims)
	require.NoError(t, err)
	assert.Equal(t, 1, fromAny.SecretWrappingKeys.JWKSet.Len())

	_, err = appraisal.MarshalCBOR()
	assert.ErrorContains(t, err, "a JWK Set cannot be serialized as CBOR")

	appraisal.SecretWrappingKeys = &SecretWrappingKeys{COSEKeySet: []cose.Key{testCOSEKey()}}
	data, err = appraisal.MarshalCBOR()
	require.NoError(t, err)

	var fromCBOR Appraisal
	require.NoError(t, fromCBOR.UnmarshalCBOR(data))
	assert.Equal(t, appraisal, &fromCBOR)

	claims["eat_secret_wrapping_keys"] = 1
	_, err = AppraisalFromAny(claims)
	assert.EqualError(t, err, "eat_secret_wrapping_keys: expected a JWK Set or a COSE_KeySet, got int")

	appraisal.SecretWrappingKeys = &SecretWrappingKeys{}
	assert.EqualError(t, appraisal.Validate(), "eat_secret_wrapping_keys: no keys")

	appraisal.SecretWrappingKeys = &jsonKeys
	appraisal.VerifierClaims = map[eat.IntOrString]any{
		eat.IntOrStringFromString("eat_secret_wrapping_keys"): map[string]any{},
	}
	assert.EqualError(t, appraisal.Validate(), "eat_secret_wrapping_keys: must not also be in ear_verifier_claims")
}
