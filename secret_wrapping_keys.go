// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package ear

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/veraison/go-cose"
)

// SecretWrappingKeys holds the public keys an attester publishes so that a
// relying party can wrap secrets to it (eat_secret_wrapping_keys). The value
// is a JWK Set in JSON and a COSE_KeySet in CBOR. Exactly one of JWKSet and
// COSEKeySet must be set, and the receiver can only be serialized in the
// corresponding encoding.
type SecretWrappingKeys struct {
	JWKSet     jwk.Set
	COSEKeySet []cose.Key
}

// JWK private key parameters (RFC 7518 Section 6)
var jwkPrivateParams = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "priv"}

// SecretWrappingKeysFromAny returns a pointer to a SecretWrappingKeys obtained
// from the provided value: a SecretWrappingKeys (or a pointer to one), a
// jwk.Set, a []cose.Key, a JWK Set decoded from JSON, or a COSE_KeySet decoded
// from CBOR.
func SecretWrappingKeysFromAny(value any) (*SecretWrappingKeys, error) {
	valueInfo := reflect.ValueOf(value)
	if valueInfo.Kind() == reflect.Pointer && valueInfo.IsNil() {
		return nil, errors.New("nil pointer")
	}

	var ret SecretWrappingKeys

	switch t := value.(type) {
	case *SecretWrappingKeys:
		ret = *t
	case SecretWrappingKeys:
		ret = t
	case jwk.Set:
		ret.JWKSet = t
	case []cose.Key:
		ret.COSEKeySet = t
	case map[string]any:
		data, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}

		if ret.JWKSet, err = jwk.Parse(data); err != nil {
			return nil, fmt.Errorf("JWK Set: %w", err)
		}
	case []any:
		data, err := em.Marshal(t)
		if err != nil {
			return nil, err
		}

		if err := dm.Unmarshal(data, &ret.COSEKeySet); err != nil {
			return nil, fmt.Errorf("COSE_KeySet: %w", err)
		}
	default:
		return nil, fmt.Errorf("expected a JWK Set or a COSE_KeySet, got %T", value)
	}

	return &ret, ret.Validate()
}

// Validate returns an error unless exactly one of JWKSet and COSEKeySet is
// set, the set is not empty, and it only contains public keys.
func (o SecretWrappingKeys) Validate() error {
	switch {
	case o.JWKSet != nil && o.COSEKeySet != nil:
		return errors.New("both JWK Set and COSE_KeySet set")
	case o.JWKSet != nil:
		if o.JWKSet.Len() == 0 {
			return errors.New("empty JWK Set")
		}

		for i := range o.JWKSet.Len() {
			key, _ := o.JWKSet.Key(i)
			if err := validatePublicJWK(key); err != nil {
				return fmt.Errorf("key %d: %w", i, err)
			}
		}
	case o.COSEKeySet != nil:
		if len(o.COSEKeySet) == 0 {
			return errors.New("empty COSE_KeySet")
		}

		for i, key := range o.COSEKeySet {
			if err := validatePublicCOSEKey(key); err != nil {
				return fmt.Errorf("key %d: %w", i, err)
			}
		}
	default:
		return errors.New("no keys")
	}

	return nil
}

// WrappingKeys returns the subset of keys whose own parameters (alg or
// key_ops) indicate that they are intended for encryption, key wrapping or
// key agreement. A relying party must not wrap a secret with any other key.
// The result uses the same encoding as the receiver and may be empty.
func (o SecretWrappingKeys) WrappingKeys() SecretWrappingKeys {
	var ret SecretWrappingKeys

	if o.JWKSet != nil {
		ret.JWKSet = jwk.NewSet()
		for i := range o.JWKSet.Len() {
			key, _ := o.JWKSet.Key(i)
			if isWrappingJWK(key) {
				_ = ret.JWKSet.AddKey(key)
			}
		}
	}

	if o.COSEKeySet != nil {
		ret.COSEKeySet = []cose.Key{}
		for _, key := range o.COSEKeySet {
			if isWrappingCOSEKey(key) {
				ret.COSEKeySet = append(ret.COSEKeySet, key)
			}
		}
	}

	return ret
}

func (o SecretWrappingKeys) MarshalJSON() ([]byte, error) {
	if o.JWKSet == nil {
		return nil, errors.New("eat_secret_wrapping_keys: a COSE_KeySet cannot be serialized as JSON")
	}

	if err := o.Validate(); err != nil {
		return nil, err
	}

	return json.Marshal(o.JWKSet)
}

func (o *SecretWrappingKeys) UnmarshalJSON(data []byte) error {
	set, err := jwk.Parse(data)
	if err != nil {
		return fmt.Errorf("JWK Set: %w", err)
	}

	ret := SecretWrappingKeys{JWKSet: set}
	if err := ret.Validate(); err != nil {
		return err
	}

	*o = ret

	return nil
}

func (o SecretWrappingKeys) MarshalCBOR() ([]byte, error) {
	if o.COSEKeySet == nil {
		return nil, errors.New("eat_secret_wrapping_keys: a JWK Set cannot be serialized as CBOR")
	}

	if err := o.Validate(); err != nil {
		return nil, err
	}

	return em.Marshal(o.COSEKeySet)
}

func (o *SecretWrappingKeys) UnmarshalCBOR(data []byte) error {
	var set []cose.Key
	if err := dm.Unmarshal(data, &set); err != nil {
		return fmt.Errorf("COSE_KeySet: %w", err)
	}

	ret := SecretWrappingKeys{COSEKeySet: set}
	if err := ret.Validate(); err != nil {
		return err
	}

	*o = ret

	return nil
}

func validatePublicJWK(key jwk.Key) error {
	if key.KeyType() == jwa.OctetSeq() {
		return errors.New("symmetric key")
	}

	if asym, ok := key.(jwk.AsymmetricKey); ok && asym.IsPrivate() {
		return errors.New("private key")
	}

	for _, param := range jwkPrivateParams {
		if key.Has(param) {
			return fmt.Errorf("private key parameter %q", param)
		}
	}

	return nil
}

func isWrappingJWK(key jwk.Key) bool {
	if alg, ok := key.Algorithm(); ok {
		if _, ok := alg.(jwa.KeyEncryptionAlgorithm); ok {
			return true
		}
	}

	ops, _ := key.KeyOps()
	for _, op := range ops {
		switch op {
		case jwk.KeyOpEncrypt, jwk.KeyOpWrapKey, jwk.KeyOpDeriveKey, jwk.KeyOpDeriveBits:
			return true
		}
	}

	return false
}

// COSE key types not defined by go-cose (IANA "COSE Key Types" registry)
const (
	coseKeyTypeRSA cose.KeyType = 3
	coseKeyTypeAKP cose.KeyType = 7
)

// private key parameters of the COSE key types (RFC 9053 Section 7, RFC 8230
// Section 4, draft-ietf-cose-dilithium)
var coseKeyPrivateParams = map[cose.KeyType][]int64{
	cose.KeyTypeOKP: {cose.KeyLabelOKPD},
	cose.KeyTypeEC2: {cose.KeyLabelEC2D},
	coseKeyTypeRSA:  {-3, -4, -5, -6, -7, -8, -9, -10, -11, -12},
	coseKeyTypeAKP:  {-2},
}

// COSE algorithms for key agreement (RFC 9053 Section 6.3)
var coseWrappingAlgorithms = []cose.Algorithm{
	cose.AlgorithmECDHESHKDF256, cose.AlgorithmECDHESHKDF512,
	cose.AlgorithmECDHSSHKDF256, cose.AlgorithmECDHSSHKDF512,
	cose.AlgorithmECDHESA128KW, cose.AlgorithmECDHESA192KW, cose.AlgorithmECDHESA256KW,
	cose.AlgorithmECDHSSA128KW, cose.AlgorithmECDHSSA192KW, cose.AlgorithmECDHSSA256KW,
}

// COSE key operations for encryption, key wrapping and key agreement
var coseWrappingOps = []cose.KeyOp{
	cose.KeyOpEncrypt, cose.KeyOpWrapKey, cose.KeyOpDeriveKey, cose.KeyOpDeriveBits,
}

// validatePublicCOSEKey returns an error if the key type is missing, the key
// is symmetric, or private key parameters are present. Further consistency
// checks are done by cose.Key when decoding.
func validatePublicCOSEKey(key cose.Key) error {
	switch key.Type {
	case cose.KeyTypeReserved:
		return errors.New("kty: missing")
	case cose.KeyTypeSymmetric:
		return errors.New("symmetric key")
	}

	for _, label := range coseKeyPrivateParams[key.Type] {
		if _, ok := key.Params[label]; ok {
			return fmt.Errorf("private key parameter %d", label)
		}
	}

	return nil
}

func isWrappingCOSEKey(key cose.Key) bool {
	if slices.Contains(coseWrappingAlgorithms, key.Algorithm) {
		return true
	}

	for _, op := range key.Ops {
		if slices.Contains(coseWrappingOps, op) {
			return true
		}
	}

	return false
}
