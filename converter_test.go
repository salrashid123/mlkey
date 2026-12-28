package mlkey

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	mlkem768Default  = "./example/certs/priv-ml-kem-768-default.pem"
	mlkem768BareSeed = "./example/certs/priv-ml-kem-768-bare-seed.pem"
	mlkem768SeedOnly = "./example/certs/priv-ml-kem-768-seed-only.pem"
	mlkem768SeedPriv = "./example/certs/priv-ml-kem-768-seed-priv.pem"

	mlkem1024Default  = "./example/certs/priv-ml-kem-1024-default.pem"
	mlkem1024BareSeed = "./example/certs/priv-ml-kem-1024-bare-seed.pem"
	mlkem1024SeedOnly = "./example/certs/priv-ml-kem-1024-seed-only.pem"
	mlkem1024SeedPriv = "./example/certs/priv-ml-kem-1024-seed-priv.pem"

	mldsa44Default  = "./example/certs/priv-ml-dsa-44-default.pem"
	mldsa44SeedPriv = "./example/certs/priv-ml-dsa-44-seed-priv.pem"
	mldsa44SeedOnly = "./example/certs/priv-ml-dsa-44-seed-only.pem"
	mldsa44BareSeed = "./example/certs/priv-ml-dsa-44-bare-seed.pem"

	mldsa65Default  = "./example/certs/priv-ml-dsa-65-default.pem"
	mldsa65SeedPriv = "./example/certs/priv-ml-dsa-65-seed-priv.pem"
	mldsa65SeedOnly = "./example/certs/priv-ml-dsa-65-seed-only.pem"
	mldsa65BareSeed = "./example/certs/priv-ml-dsa-65-bare-seed.pem"

	mldsa87Default  = "./example/certs/priv-ml-dsa-87-default.pem"
	mldsa87SeedPriv = "./example/certs/priv-ml-dsa-87-seed-priv.pem"
	mldsa87SeedOnly = "./example/certs/priv-ml-dsa-87-seed-only.pem"
	mldsa87BareSeed = "./example/certs/priv-ml-dsa-87-bare-seed.pem"

	xwingPrivate = "./example/certs/priv-xwing.pem"
	xwingPublic  = "./example/certs/pub-xwing.pem"

	expectedDecapsulationKey768Hex  = "4dfe5cbfaad859ec89a612239d10ffdc38e88cbc895996d0762fcc45ed9bb1e2687fe8c7eb00150c7d2acb47933e951f09b8f9ccfba852cce8bd07781cce9e2d"
	expectedDecapsulationKey1024Hex = "d11a2a033edd22485d723a69f256d44fe03246d93f93914c7fa45cf5aff786fafb7116264b8b9344040c191a23475979c752749fa2dec742ba24ab2bda76e6d2"
	expectedMLDSA44PrivateKeyHex    = "1935bfd3d168432eeac3a8a2b57bd8d2776277872f64aaf1adde843b1ac97d7a"
	expectedMLDSA65PrivateKeyHex    = "b807d3dff5be4c9ae59f401cbaa10da5a16ed5836d3731749de9604ad1bc9223"
	expectedMLDSA87PrivateKeyHex    = "78f5c1560657a052b37a455942605bc4400a57536fe0eb05ffe0312ade2342df"
)

func TestMLKEMPrivateKeyInfo(t *testing.T) {

	tests := []struct {
		name        string
		keyfile     string
		oid         asn1.ObjectIdentifier
		expectedKey string
	}{

		{"mlkem768Default", mlkem768Default, MLKEM768_OID, expectedDecapsulationKey768Hex},
		{"mlkem768SeedPriv", mlkem768SeedPriv, MLKEM768_OID, expectedDecapsulationKey768Hex},
		{"mlkem768BareSeed", mlkem768BareSeed, MLKEM768_OID, expectedDecapsulationKey768Hex},
		{"mlkem768SeedOnly", mlkem768SeedOnly, MLKEM768_OID, expectedDecapsulationKey768Hex},

		{"mlkem1024Default", mlkem1024Default, MLKEM1024_OID, expectedDecapsulationKey1024Hex},
		{"mlkem1024SeedPriv", mlkem1024SeedPriv, MLKEM1024_OID, expectedDecapsulationKey1024Hex},
		{"mlkem1024BareSeed", mlkem1024BareSeed, MLKEM1024_OID, expectedDecapsulationKey1024Hex},
		{"mlkem1024SeedOnly", mlkem1024SeedOnly, MLKEM1024_OID, expectedDecapsulationKey1024Hex},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			privateKey, err := os.ReadFile(tc.keyfile)
			require.NoError(t, err)

			prBlock, rest := pem.Decode([]byte(privateKey))
			require.Zero(t, len(rest))

			privateKeySeed, err := FormatPKCS8PrivateKey(prBlock.Bytes)
			require.NoError(t, err)

			parsedPr, err := x509.ParsePKCS8PrivateKey(privateKeySeed)
			require.NoError(t, err)

			if tc.oid.Equal(MLKEM768_OID) {
				dk, ok := parsedPr.(*mlkem.DecapsulationKey768)
				require.True(t, ok)
				expectedDecapsulationKey, err := hex.DecodeString(tc.expectedKey)
				require.NoError(t, err)

				require.True(t, bytes.Equal(expectedDecapsulationKey, dk.Bytes()))

				ekBytes := dk.EncapsulationKey().Bytes()

				ek, err := mlkem.NewEncapsulationKey768(ekBytes)
				require.NoError(t, err)

				ss, ciphertext := ek.Encapsulate()
				ss2, err := dk.Decapsulate(ciphertext)
				require.NoError(t, err)

				require.True(t, bytes.Equal(ss, ss2))

			} else if tc.oid.Equal(MLKEM1024_OID) {
				dk, ok := parsedPr.(*mlkem.DecapsulationKey1024)
				require.True(t, ok)

				expectedDecapsulationKey, err := hex.DecodeString(tc.expectedKey)
				require.NoError(t, err)

				require.True(t, bytes.Equal(expectedDecapsulationKey, dk.Bytes()))

				ekBytes := dk.EncapsulationKey().Bytes()

				ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
				require.NoError(t, err)

				ss, ciphertext := ek.Encapsulate()
				ss2, err := dk.Decapsulate(ciphertext)
				require.NoError(t, err)

				require.True(t, bytes.Equal(ss, ss2))

			}

		})
	}
}

func TestMLDSAPrivateKeyInfo(t *testing.T) {

	tests := []struct {
		name        string
		keyfile     string
		oid         asn1.ObjectIdentifier
		expectedKey string
	}{

		{"mldsa44Default", mldsa44Default, MLDSA44_OID, expectedMLDSA44PrivateKeyHex},
		{"mldsa44SeedPriv", mldsa44SeedPriv, MLDSA44_OID, expectedMLDSA44PrivateKeyHex},
		{"mldsa44BareSeed", mldsa44BareSeed, MLDSA44_OID, expectedMLDSA44PrivateKeyHex},
		{"mldsa44SeedOnly", mldsa44SeedOnly, MLDSA44_OID, expectedMLDSA44PrivateKeyHex},

		{"mldsa65Default", mldsa65Default, MLDSA65_OID, expectedMLDSA65PrivateKeyHex},
		{"mldsa65SeedPriv", mldsa65SeedPriv, MLDSA65_OID, expectedMLDSA65PrivateKeyHex},
		{"mldsa65BareSeed", mldsa65BareSeed, MLDSA65_OID, expectedMLDSA65PrivateKeyHex},
		{"mldsa65SeedOnly", mldsa65SeedOnly, MLDSA65_OID, expectedMLDSA65PrivateKeyHex},

		{"mldsa87Default", mldsa87Default, MLDSA87_OID, expectedMLDSA87PrivateKeyHex},
		{"mldsa87SeedPriv", mldsa87SeedPriv, MLDSA87_OID, expectedMLDSA87PrivateKeyHex},
		{"mldsa87BareSeed", mldsa87BareSeed, MLDSA87_OID, expectedMLDSA87PrivateKeyHex},
		{"mldsa87SeedOnly", mldsa87SeedOnly, MLDSA87_OID, expectedMLDSA87PrivateKeyHex},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			privateKey, err := os.ReadFile(tc.keyfile)
			require.NoError(t, err)

			prBlock, rest := pem.Decode([]byte(privateKey))
			require.Zero(t, len(rest))
			privateKeySeed, err := FormatPKCS8PrivateKey(prBlock.Bytes)
			require.NoError(t, err)

			parsedPr, err := x509.ParsePKCS8PrivateKey(privateKeySeed)
			require.NoError(t, err)

			dk, ok := parsedPr.(*mldsa.PrivateKey)
			require.True(t, ok)

			expectedKey, err := hex.DecodeString(tc.expectedKey)
			require.NoError(t, err)

			require.True(t, bytes.Equal(expectedKey, dk.Bytes()))

			message := []byte("foo")
			opts := &mldsa.Options{Context: "somecontext"}

			signature, err := dk.Sign(nil, message, opts)
			require.NoError(t, err)

			pubBytes := dk.PublicKey().Bytes()
			dpubKey, err := mldsa.NewPublicKey(dk.PublicKey().Parameters(), pubBytes)
			require.NoError(t, err)

			err = mldsa.Verify(dpubKey, message, signature, opts)
			require.NoError(t, err)

		})
	}
}

func TestStaticConstants(t *testing.T) {
	// Verify derived size constants match FIPS 203 / FIPS 204 / RFC 9935 / RFC 9881
	// and OpenSSL's ML_COMMON_PKCS8_FMT specifications.
	require.Equal(t, 64, mlkemInnerPayloadSizeBareSeed)
	require.Equal(t, 66, mlkemInnerPayloadSizeSeedOnly)
	require.Equal(t, 1706, mlkem512InnerPayloadSizeSeedPriv)  // 0x06aa
	require.Equal(t, 2474, mlkem768InnerPayloadSizeSeedPriv)  // 0x09aa
	require.Equal(t, 3242, mlkem1024InnerPayloadSizeSeedPriv) // 0x0caa

	require.Equal(t, 32, mldsaInnerPayloadSizeBareSeed)
	require.Equal(t, 34, mldsaInnerPayloadSizeSeedOnly)
	require.Equal(t, 2602, mldsa44InnerPayloadSizeSeedPriv) // 0x0a2a
	require.Equal(t, 4074, mldsa65InnerPayloadSizeSeedPriv) // 0x0fea
	require.Equal(t, 4938, mldsa87InnerPayloadSizeSeedPriv) // 0x134a

	// Verify canonical PKCS#8 seed-only wrapper overhead for every supported OID.
	for _, spec := range supportedKeySpecs {
		seedOnly := make([]byte, spec.seedOnlySize)
		seedOnly[0] = derTagSeedOnly
		seedOnly[1] = byte(spec.seedSize)

		der, err := asn1.Marshal(PrivateKeyInfo{
			Version: 0,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm: spec.oid,
			},
			PrivateKey: seedOnly,
		})
		require.NoError(t, err, spec.name)
		require.Equal(t, derPKCS8SeedOnlyWrapperSize+spec.seedOnlySize, len(der), spec.name)
	}
}

func TestFormatPKCS8PrivateKeyCanonicalAndNonAliasing(t *testing.T) {
	groups := []struct {
		name  string
		files []string
	}{
		{"ML-KEM-768", []string{mlkem768Default, mlkem768SeedPriv, mlkem768BareSeed, mlkem768SeedOnly}},
		{"ML-KEM-1024", []string{mlkem1024Default, mlkem1024SeedPriv, mlkem1024BareSeed, mlkem1024SeedOnly}},
		{"ML-DSA-44", []string{mldsa44Default, mldsa44SeedPriv, mldsa44BareSeed, mldsa44SeedOnly}},
		{"ML-DSA-65", []string{mldsa65Default, mldsa65SeedPriv, mldsa65BareSeed, mldsa65SeedOnly}},
		{"ML-DSA-87", []string{mldsa87Default, mldsa87SeedPriv, mldsa87BareSeed, mldsa87SeedOnly}},
	}

	for _, g := range groups {
		t.Run(g.name, func(t *testing.T) {
			var canonical []byte
			for _, file := range g.files {
				raw, err := os.ReadFile(file)
				require.NoError(t, err)
				blk, rest := pem.Decode(raw)
				require.NotNil(t, blk)
				require.Empty(t, rest)

				origCopy := bytes.Clone(blk.Bytes)
				formatted, err := FormatPKCS8PrivateKey(blk.Bytes)
				require.NoError(t, err, file)

				if canonical == nil {
					canonical = bytes.Clone(formatted)
				} else {
					require.Equal(t, canonical, formatted, file)
				}

				// Mutating returned slice must not mutate caller's input slice.
				formatted[0] ^= 0xff
				require.Equal(t, origCopy, blk.Bytes, "input slice aliased for %s", file)
			}
		})
	}
}

func marshalSyntheticSeedPriv(t *testing.T, oid asn1.ObjectIdentifier, seed, expanded []byte) []byte {
	t.Helper()
	seq, err := asn1.Marshal(struct {
		Seed        []byte
		ExpandedKey []byte
	}{
		Seed:        seed,
		ExpandedKey: expanded,
	})
	require.NoError(t, err)

	der, err := asn1.Marshal(PrivateKeyInfo{
		Version: 0,
		PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: oid,
		},
		PrivateKey: seq,
	})
	require.NoError(t, err)
	return der
}

func TestFormatPKCS8PrivateKeyEdgeCases(t *testing.T) {
	t.Run("unsupported algorithm OID returns error", func(t *testing.T) {
		der, err := asn1.Marshal(PrivateKeyInfo{
			Version:             0,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{Algorithm: XWING_OID},
			PrivateKey:          bytes.Repeat([]byte{0x01}, 32),
		})
		require.NoError(t, err)

		out, err := FormatPKCS8PrivateKey(der)
		require.Error(t, err)
		require.Nil(t, out)
	})

	t.Run("non-absent algorithm parameters rejected", func(t *testing.T) {
		der, err := asn1.Marshal(PrivateKeyInfo{
			Version: 0,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  MLKEM768_OID,
				Parameters: asn1.NullRawValue,
			},
			PrivateKey: bytes.Repeat([]byte{0x01}, mlkemSeedSize),
		})
		require.NoError(t, err)

		out, err := FormatPKCS8PrivateKey(der)
		require.Error(t, err)
		require.Nil(t, out)
	})

	t.Run("cross-variant seed-priv size mismatch rejected", func(t *testing.T) {
		// ML-KEM-1024 payload under ML-KEM-768 OID
		derKEM := marshalSyntheticSeedPriv(t, MLKEM768_OID,
			bytes.Repeat([]byte{0x01}, mlkemSeedSize),
			bytes.Repeat([]byte{0x02}, mlkem1024ExpandedKeySize),
		)
		out, err := FormatPKCS8PrivateKey(derKEM)
		require.Error(t, err)
		require.Nil(t, out)

		// ML-DSA-87 payload under ML-DSA-44 OID
		derDSA := marshalSyntheticSeedPriv(t, MLDSA44_OID,
			bytes.Repeat([]byte{0x01}, mldsaSeedSize),
			bytes.Repeat([]byte{0x02}, mldsa87ExpandedKeySize),
		)
		out, err = FormatPKCS8PrivateKey(derDSA)
		require.Error(t, err)
		require.Nil(t, out)
	})

	t.Run("malformed seed-priv inner lengths rejected", func(t *testing.T) {
		// Construct SEQUENCE with total size == mlkem768InnerPayloadSizeSeedPriv (2474),
		// but wrong split: 10-byte seed + 2454-byte expanded key.
		der := marshalSyntheticSeedPriv(t, MLKEM768_OID,
			bytes.Repeat([]byte{0x01}, 10),
			bytes.Repeat([]byte{0x02}, mlkem768ExpandedKeySize+(mlkemSeedSize-10)),
		)
		out, err := FormatPKCS8PrivateKey(der)
		require.Error(t, err)
		require.Nil(t, out)
	})

	t.Run("malformed seed-only prefix rejected", func(t *testing.T) {
		badPayload := make([]byte, mlkemInnerPayloadSizeSeedOnly)
		badPayload[0] = 0x81 // wrong tag
		badPayload[1] = mlkemSeedSize
		der, err := asn1.Marshal(PrivateKeyInfo{
			Version:             0,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
			PrivateKey:          badPayload,
		})
		require.NoError(t, err)

		out, err := FormatPKCS8PrivateKey(der)
		require.Error(t, err)
		require.Nil(t, out)
	})

	t.Run("expanded-only formats rejected", func(t *testing.T) {
		// bare-priv
		barePriv, err := asn1.Marshal(PrivateKeyInfo{
			Version:             0,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
			PrivateKey:          bytes.Repeat([]byte{0x03}, mlkem768ExpandedKeySize),
		})
		require.NoError(t, err)
		_, err = FormatPKCS8PrivateKey(barePriv)
		require.ErrorContains(t, err, "expanded-only")

		// priv-only (OCTET STRING wrapped expanded key)
		privOnlyPayload := make([]byte, derLongOctetHeaderSize+mlkem768ExpandedKeySize)
		privOnlyPayload[0] = derTagOctetStr
		privOnlyPayload[1] = derLenLong2Bytes
		binary.BigEndian.PutUint16(privOnlyPayload[2:4], mlkem768ExpandedKeySize)
		privOnly, err := asn1.Marshal(PrivateKeyInfo{
			Version:             0,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
			PrivateKey:          privOnlyPayload,
		})
		require.NoError(t, err)
		_, err = FormatPKCS8PrivateKey(privOnly)
		require.ErrorContains(t, err, "expanded-only")
	})

	t.Run("trailing data rejected", func(t *testing.T) {
		raw, err := os.ReadFile(mlkem768SeedOnly)
		require.NoError(t, err)
		blk, _ := pem.Decode(raw)
		withTrailing := append(bytes.Clone(blk.Bytes), 0x00)

		_, err = FormatPKCS8PrivateKey(withTrailing)
		require.Error(t, err)
	})

	t.Run("unsupported PKCS#8 version rejected", func(t *testing.T) {
		der, err := asn1.Marshal(PrivateKeyInfo{
			Version:             2,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
			PrivateKey:          bytes.Repeat([]byte{0x01}, mlkemSeedSize),
		})
		require.NoError(t, err)

		_, err = FormatPKCS8PrivateKey(der)
		require.Error(t, err)
	})

	t.Run("PKCS#8 v2 seed-only normalizes to v1", func(t *testing.T) {
		seed := bytes.Repeat([]byte{0x42}, mldsaSeedSize)
		seedOnly := append([]byte{derTagSeedOnly, mldsaSeedSize}, seed...)

		v2DER, err := asn1.Marshal(PrivateKeyInfo{
			Version:             1,
			PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{Algorithm: MLDSA65_OID},
			PrivateKey:          seedOnly,
		})
		require.NoError(t, err)

		formatted, err := FormatPKCS8PrivateKey(v2DER)
		require.NoError(t, err)

		parsed, err := x509.ParsePKCS8PrivateKey(formatted)
		require.NoError(t, err)
		sk, ok := parsed.(*mldsa.PrivateKey)
		require.True(t, ok)
		require.Equal(t, seed, sk.Bytes())

		var info PrivateKeyInfo
		_, err = asn1.Unmarshal(formatted, &info)
		require.NoError(t, err)
		require.Equal(t, 0, info.Version)
	})
}

func BenchmarkFormatPKCS8PrivateKey(b *testing.B) {
	cases := []struct {
		name string
		file string
	}{
		{"MLKEM768_SeedOnly", mlkem768SeedOnly},
		{"MLKEM768_BareSeed", mlkem768BareSeed},
		{"MLKEM768_SeedPriv", mlkem768SeedPriv},
		{"MLDSA65_SeedOnly", mldsa65SeedOnly},
		{"MLDSA65_BareSeed", mldsa65BareSeed},
		{"MLDSA65_SeedPriv", mldsa65SeedPriv},
	}

	for _, tc := range cases {
		raw, err := os.ReadFile(tc.file)
		require.NoError(b, err)
		blk, _ := pem.Decode(raw)
		require.NotNil(b, blk)

		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				out, err := FormatPKCS8PrivateKey(blk.Bytes)
				if err != nil || len(out) == 0 {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestXWingPrivateKey(t *testing.T) {
	cases := []struct {
		name           string
		privateKeyfile string
		publicKeyfile  string
	}{
		{"xwingPrivate", xwingPrivate, xwingPublic},
	}

	for _, tc := range cases {
		raw, err := os.ReadFile(tc.privateKeyfile)
		require.NoError(t, err)

		prBlock, _ := pem.Decode(raw)
		require.NotNil(t, prBlock)

		k, err := ParseXWingPKCS8PrivateKey(prBlock.Bytes)
		require.NoError(t, err)

		kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()

		loadedPrivKey, err := kem.NewPrivateKey(k)
		require.NoError(t, err)

		info := []byte("app-context")
		msg := []byte("secret payload")

		ciphertext, err := hpke.Seal(loadedPrivKey.PublicKey(), kdf, aead, info, msg)
		require.NoError(t, err)

		plaintext, err := hpke.Open(loadedPrivKey, kdf, aead, info, ciphertext)
		require.NoError(t, err)

		require.True(t, bytes.Equal(plaintext, msg))

		///

		rawPub, err := os.ReadFile(tc.publicKeyfile)
		require.NoError(t, err)
		puBlock, _ := pem.Decode(rawPub)
		require.NotNil(t, prBlock)

		pu, err := ParseXWingPKCS8PublicKey(puBlock.Bytes)
		require.NoError(t, err)

		loadedPublicKey, err := kem.NewPublicKey(pu)
		require.NoError(t, err)

		pubciphertext, err := hpke.Seal(loadedPublicKey, kdf, aead, info, msg)
		require.NoError(t, err)

		pubplaintext, err := hpke.Open(loadedPrivKey, kdf, aead, info, pubciphertext)
		require.NoError(t, err)

		require.True(t, bytes.Equal(pubplaintext, msg))

	}
}
