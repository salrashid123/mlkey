package main

import (
	"crypto/hpke"
	"encoding/pem"

	"flag"
	"fmt"
	"os"

	mlkey "github.com/salrashid123/mlkey"
)

var (
	privkey = flag.String("privkey", "certs/priv-xwing.pem", "Private Key")
	pubkey  = flag.String("pubkey", "certs/pub-xwing.pem", "Private Key")
)

func main() {
	flag.Parse()

	privPEMBytes, err := os.ReadFile(*privkey)
	if err != nil {
		panic(err)
	}

	// or get it from the PEM
	prBlock, rest := pem.Decode(privPEMBytes)
	if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	k, err := mlkey.ParseXWingPKCS8PrivateKey(prBlock.Bytes)
	if err != nil {
		panic(err)
	}

	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	loadedPrivKey, err := kem.NewPrivateKey(k)
	if err != nil {
		panic(err)
	}
	info := []byte("app-context")
	msg := []byte("secret payload")

	ciphertext, err := hpke.Seal(loadedPrivKey.PublicKey(), kdf, aead, info, msg)
	if err != nil {
		panic(err)
	}
	plaintext, err := hpke.Open(loadedPrivKey, kdf, aead, info, ciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("plaintext :%s\n", string(plaintext))

	/// read the public key
	rawPub, err := os.ReadFile(*pubkey)
	if err != nil {
		panic(err)
	}
	puBlock, _ := pem.Decode(rawPub)

	pu, err := mlkey.ParseXWingPKCS8PublicKey(puBlock.Bytes)
	if err != nil {
		panic(err)
	}
	loadedPublicKey, err := kem.NewPublicKey(pu)
	if err != nil {
		panic(err)
	}
	pubciphertext, err := hpke.Seal(loadedPublicKey, kdf, aead, info, msg)
	if err != nil {
		panic(err)
	}
	rpubplaintext, err := hpke.Open(loadedPrivKey, kdf, aead, info, pubciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("plaintext :%s\n", string(rpubplaintext))

}
