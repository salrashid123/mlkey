package mlkey

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
)

var (
	// ML-KEM OIDs (NIST CSOR / RFC 9935)
	MLKEM512_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	MLKEM768_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	MLKEM1024_OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

	// X-Wing OID (draft-connolly-cfrg-xwing-kem)
	XWING_OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}

	// ML-DSA OIDs (NIST CSOR / RFC 9881)
	MLDSA44_OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	MLDSA65_OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	MLDSA87_OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

//	PrivateKeyInfo ::= SEQUENCE {
//	  version                   Version,
//	  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
//	  privateKey                PrivateKey,
//	  attributes           [0]  IMPLICIT Attributes OPTIONAL }
//
// Version ::= INTEGER
// PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
// PrivateKey ::= OCTET STRING
// Attributes ::= SET OF Attribute
type PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte      `asn1:""`                            // The actual key data, an OCTET STRING
	Attributes          []Attribute `asn1:"optional,tag:0,implicit,set"` // Optional attributes
}

//	Attribute ::= SEQUENCE {
//	  attrType OBJECT IDENTIFIER,
//	  attrValues SET OF AttributeValue }
//
// AttributeValue ::= ANY
type Attribute struct {
	Type asn1.ObjectIdentifier
	// This should be a SET OF ANY, but Go's asn1 parser can't handle slices of
	// RawValues. Use value() to get an AnySet of the value.
	RawValue []asn1.RawValue `asn1:"set"`
}

//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	     algorithm            AlgorithmIdentifier,
//	     subjectPublicKey     BIT STRING  }
type SubjectPublicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

const (
	// ASN.1 DER tags and length markers for RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA):
	// https://docs.openssl.org/4.1/man7/EVP_PKEY-ML-KEM/#provider-configuration-parameters
	//
	//   PrivateKey ::= CHOICE {
	//     seed        [0] IMPLICIT OCTET STRING (SIZE (seedSize)),
	//     expandedKey OCTET STRING (SIZE (expandedKeySize)),
	//     both SEQUENCE {
	//       seed        OCTET STRING (SIZE (seedSize)),
	//       expandedKey OCTET STRING (SIZE (expandedKeySize)) } }
	derTagSeedOnly   = 0x80 // [0] IMPLICIT OCTET STRING (context-specific, primitive, tag 0)
	derTagOctetStr   = 0x04 // UNIVERSAL PRIMITIVE OCTET STRING
	derTagSequence   = 0x30 // UNIVERSAL CONSTRUCTED SEQUENCE
	derLenLong2Bytes = 0x82 // DER long-form length with 2 length octets (lengths 256..65535)

	// ASN.1 DER TLV header sizes (in bytes)
	derSeedOnlyHeaderSize     = 2 // 0x80 <1-byte seed length> (seed size < 128)
	derShortOctetHeaderSize   = 2 // 0x04 <1-byte seed length> (seed size < 128)
	derLongOctetHeaderSize    = 4 // 0x04 0x82 <2-byte expanded key length> (256..65535)
	derLongSequenceHeaderSize = 4 // 0x30 0x82 <2-byte sequence body length> (256..65535)

	// Canonical PKCS#8 v1 wrapper overhead around a short (< 128 B) seed-only
	// privateKey OCTET STRING for 9-byte NIST algorithm OIDs with absent parameters:
	//   outer SEQUENCE header (2) + INTEGER 0 (3) + AlgorithmIdentifier (13) + OCTET STRING header (2) = 20
	derPKCS8SeedOnlyWrapperSize = 20

	// ML-KEM key sizes (FIPS 203 / RFC 9935)
	mlkemSeedSize            = mlkem.SeedSize // 64   (0x0040)
	mlkem512ExpandedKeySize  = 1632           // 0x0660
	mlkem768ExpandedKeySize  = 2400           // 0x0960
	mlkem1024ExpandedKeySize = 3168           // 0x0c60

	mlkemInnerPayloadSizeBareSeed     = mlkemSeedSize                                                                                                           // 64   (0x0040)
	mlkemInnerPayloadSizeSeedOnly     = derSeedOnlyHeaderSize + mlkemSeedSize                                                                                   // 66   (0x0042)
	mlkem512InnerPayloadSizeSeedPriv  = derLongSequenceHeaderSize + derShortOctetHeaderSize + mlkemSeedSize + derLongOctetHeaderSize + mlkem512ExpandedKeySize  // 1706 (0x06aa)
	mlkem768InnerPayloadSizeSeedPriv  = derLongSequenceHeaderSize + derShortOctetHeaderSize + mlkemSeedSize + derLongOctetHeaderSize + mlkem768ExpandedKeySize  // 2474 (0x09aa)
	mlkem1024InnerPayloadSizeSeedPriv = derLongSequenceHeaderSize + derShortOctetHeaderSize + mlkemSeedSize + derLongOctetHeaderSize + mlkem1024ExpandedKeySize // 3242 (0x0caa)

	// ML-DSA key sizes (FIPS 204 / RFC 9881)
	mldsaSeedSize          = mldsa.PrivateKeySize // 32   (0x0020)
	mldsa44ExpandedKeySize = 2560                 // 0x0a00
	mldsa65ExpandedKeySize = 4032                 // 0x0fc0
	mldsa87ExpandedKeySize = 4896                 // 0x1320

	mldsaInnerPayloadSizeBareSeed   = mldsaSeedSize                                                                                                         // 32   (0x0020)
	mldsaInnerPayloadSizeSeedOnly   = derSeedOnlyHeaderSize + mldsaSeedSize                                                                                 // 34   (0x0022)
	mldsa44InnerPayloadSizeSeedPriv = derLongSequenceHeaderSize + derShortOctetHeaderSize + mldsaSeedSize + derLongOctetHeaderSize + mldsa44ExpandedKeySize // 2602 (0x0a2a)
	mldsa65InnerPayloadSizeSeedPriv = derLongSequenceHeaderSize + derShortOctetHeaderSize + mldsaSeedSize + derLongOctetHeaderSize + mldsa65ExpandedKeySize // 4074 (0x0fea)
	mldsa87InnerPayloadSizeSeedPriv = derLongSequenceHeaderSize + derShortOctetHeaderSize + mldsaSeedSize + derLongOctetHeaderSize + mldsa87ExpandedKeySize // 4938 (0x134a)
)

type keySpec struct {
	name            string
	oid             asn1.ObjectIdentifier
	seedSize        int
	expandedKeySize int
	seedOnlySize    int
	seedPrivSize    int
}

var supportedKeySpecs = [...]keySpec{
	{
		name:            "ML-KEM-768",
		oid:             MLKEM768_OID,
		seedSize:        mlkemInnerPayloadSizeBareSeed,
		expandedKeySize: mlkem768ExpandedKeySize,
		seedOnlySize:    mlkemInnerPayloadSizeSeedOnly,
		seedPrivSize:    mlkem768InnerPayloadSizeSeedPriv,
	},
	{
		name:            "ML-KEM-1024",
		oid:             MLKEM1024_OID,
		seedSize:        mlkemInnerPayloadSizeBareSeed,
		expandedKeySize: mlkem1024ExpandedKeySize,
		seedOnlySize:    mlkemInnerPayloadSizeSeedOnly,
		seedPrivSize:    mlkem1024InnerPayloadSizeSeedPriv,
	},
	{
		name:            "ML-DSA-44",
		oid:             MLDSA44_OID,
		seedSize:        mldsaInnerPayloadSizeBareSeed,
		expandedKeySize: mldsa44ExpandedKeySize,
		seedOnlySize:    mldsaInnerPayloadSizeSeedOnly,
		seedPrivSize:    mldsa44InnerPayloadSizeSeedPriv,
	},
	{
		name:            "ML-DSA-65",
		oid:             MLDSA65_OID,
		seedSize:        mldsaInnerPayloadSizeBareSeed,
		expandedKeySize: mldsa65ExpandedKeySize,
		seedOnlySize:    mldsaInnerPayloadSizeSeedOnly,
		seedPrivSize:    mldsa65InnerPayloadSizeSeedPriv,
	},
	{
		name:            "ML-DSA-87",
		oid:             MLDSA87_OID,
		seedSize:        mldsaInnerPayloadSizeBareSeed,
		expandedKeySize: mldsa87ExpandedKeySize,
		seedOnlySize:    mldsaInnerPayloadSizeSeedOnly,
		seedPrivSize:    mldsa87InnerPayloadSizeSeedPriv,
	},
}

func lookupKeySpec(oid asn1.ObjectIdentifier) (keySpec, bool) {
	for _, spec := range supportedKeySpecs {
		if oid.Equal(spec.oid) {
			return spec, true
		}
	}
	return keySpec{}, false
}

// extractSeedFromSeedPriv validates the canonical DER encoding of the
// `both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }` CHOICE
// alternative and returns the seed slice without extra allocations.
func extractSeedFromSeedPriv(key []byte, spec keySpec) ([]byte, error) {
	seqBodyLen := len(key) - derLongSequenceHeaderSize
	if key[0] != derTagSequence || key[1] != derLenLong2Bytes ||
		int(binary.BigEndian.Uint16(key[2:4])) != seqBodyLen {
		return nil, fmt.Errorf("invalid %s seed-priv ASN.1 SEQUENCE header", spec.name)
	}

	seedHeaderOffset := derLongSequenceHeaderSize
	if key[seedHeaderOffset] != derTagOctetStr || int(key[seedHeaderOffset+1]) != spec.seedSize {
		return nil, fmt.Errorf("invalid %s seed-priv seed OCTET STRING header", spec.name)
	}

	seedStart := seedHeaderOffset + derShortOctetHeaderSize
	seedEnd := seedStart + spec.seedSize
	if key[seedEnd] != derTagOctetStr || key[seedEnd+1] != derLenLong2Bytes ||
		int(binary.BigEndian.Uint16(key[seedEnd+2:seedEnd+4])) != spec.expandedKeySize {
		return nil, fmt.Errorf("invalid %s seed-priv expandedKey OCTET STRING header", spec.name)
	}

	return key[seedStart:seedEnd], nil
}

// FormatPKCS8PrivateKey normalizes a PKCS#8 DER-encoded ML-KEM or ML-DSA
// private key (bare-seed, seed-only, or seed-priv) into RFC 9935 / RFC 9881
// seed-only PKCS#8 DER form.
func FormatPKCS8PrivateKey(der []byte) ([]byte, error) {
	var si PrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &si)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("trailing data after PKCS#8 PrivateKeyInfo (%d bytes)", len(rest))
	}
	if si.Version != 0 && si.Version != 1 {
		return nil, fmt.Errorf("unsupported PKCS#8 version: %d", si.Version)
	}

	spec, ok := lookupKeySpec(si.PrivateKeyAlgorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("unsupported private key algorithm OID: %s", si.PrivateKeyAlgorithm.Algorithm)
	}
	if len(si.PrivateKeyAlgorithm.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("invalid %s private key: algorithm parameters must be absent", spec.name)
	}

	key := si.PrivateKey
	var seed []byte

	switch len(key) {
	case spec.seedOnlySize:
		if key[0] != derTagSeedOnly || key[1] != byte(spec.seedSize) {
			return nil, fmt.Errorf("invalid %s seed-only ASN.1 prefix: 0x%02x%02x", spec.name, key[0], key[1])
		}
		if si.Version == 0 && len(si.Attributes) == 0 && len(der) == derPKCS8SeedOnlyWrapperSize+spec.seedOnlySize {
			return bytes.Clone(der), nil
		}
		seed = key[derSeedOnlyHeaderSize:]

	case spec.seedSize:
		// bare-seed: raw seed bytes without inner ASN.1 CHOICE tag
		seed = key

	case spec.seedPrivSize:
		// seed-priv: SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
		seed, err = extractSeedFromSeedPriv(key, spec)
		if err != nil {
			return nil, err
		}

	case spec.expandedKeySize, derLongOctetHeaderSize + spec.expandedKeySize:
		return nil, fmt.Errorf("unsupported %s expanded-only private key without seed (size %d)", spec.name, len(key))

	default:
		return nil, fmt.Errorf("unable to parse %s private key of size %d", spec.name, len(key))
	}

	seedOnly := make([]byte, spec.seedOnlySize)
	seedOnly[0] = derTagSeedOnly
	seedOnly[1] = byte(spec.seedSize)
	copy(seedOnly[derSeedOnlyHeaderSize:], seed)

	return asn1.Marshal(PrivateKeyInfo{
		Version: 0,
		PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: si.PrivateKeyAlgorithm.Algorithm,
		},
		PrivateKey: seedOnly,
		Attributes: si.Attributes,
	})
}

// ParseXWingPKCS8PrivateKey normalizes a PKCS#8 DER-encoded XWING key
// The key must be just the 'seed'
// Note, you cannot parse the return value with  x509.ParsePKCS8PrivateKey()
//
//	since go does not support xwing private keys as is
//	to use this, you can initialize a kem private key from crypto/hpke
//	  import "crypto/hpke"
//	  raw, err := os.ReadFile(privateKeyfile)
//	  prBlock, _ := pem.Decode(raw)
//	  k, err := ParseXWingPKCS8PrivateKey(prBlock.Bytes)
//	  kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
//	  loadedPrivKey, err := kem.NewPrivateKey(k)
func ParseXWingPKCS8PrivateKey(der []byte) ([]byte, error) {
	var pri PrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &pri); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("unable to parse xwing private key")
	}
	return pri.PrivateKey, nil
}

// ParseXWingPKCS8PublicKey normalizes a PKCS#8 DER-encoded XWING public key
//
//	since go does not support xwing public  keys as is
//	to use this, you can initialize a kem private key from crypto/hpke
//	  import "crypto/hpke"
//	  puPEMBytes, err := os.ReadFile(publicKeyfile)
//	  puBlock, rest := pem.Decode(puPEMBytes)
//	  k, err := ParseXWingPKCS8PrivateKey(prBlock.Bytes)
//	  loadedPubKey, err := kem.NewPublicKey(k)
func ParseXWingPKCS8PublicKey(der []byte) ([]byte, error) {
	var pui SubjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(der, &pui); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("unable to parse xwing public key")
	}
	return pui.PublicKey.Bytes, nil
}
