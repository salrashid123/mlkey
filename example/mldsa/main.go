package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"

	"flag"
	"fmt"
	"os"

	mlkey "github.com/salrashid123/mlkey"
)

var (
	// mldsa
	key = flag.String("key", "certs/priv-ml-dsa-65-default.pem", "Private Key")
)

func main() {
	flag.Parse()

	pubPEMBytes, err := os.ReadFile(*key)
	if err != nil {
		panic(err)
	}

	// or get it from the PEM
	prBlock, rest := pem.Decode(pubPEMBytes)
	if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	privateKeySeed, err := mlkey.FormatPKCS8PrivateKey(prBlock.Bytes)
	if err != nil {
		panic(err)
	}

	block := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privateKeySeed,
	}

	prpemBytes := pem.EncodeToMemory(block)
	fmt.Printf("Private Key as seed-only: \n%s\n", string(prpemBytes))

	parsedPr, err := x509.ParsePKCS8PrivateKey(privateKeySeed)
	if err != nil {
		panic(err)
	}

	dk, ok := parsedPr.(*mldsa.PrivateKey)
	if !ok {
		fmt.Printf("Not an mldsa key %v")
		return
	}
	fmt.Println(dk.PublicKey().Parameters().String())

	fmt.Printf("Key Hex: %s\n", hex.EncodeToString(dk.Bytes()))

}
