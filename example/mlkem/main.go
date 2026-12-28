package main

import (
	"crypto/mlkem"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"

	"flag"
	"fmt"
	"os"

	mlkey "github.com/salrashid123/mlkey"
)

var (
	key = flag.String("key", "certs/priv-ml-kem-768-default.pem", "Private Key")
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
	fmt.Printf("%T\n", parsedPr)

	dk768, ok := parsedPr.(*mlkem.DecapsulationKey768)
	if ok {
		fmt.Printf("%s\n", hex.EncodeToString(dk768.Bytes()))
		return
	}

	dk1024, ok := parsedPr.(*mlkem.DecapsulationKey1024)
	if ok {
		fmt.Printf("%s\n", hex.EncodeToString(dk1024.Bytes()))
		return
	}

	fmt.Printf("unexpected key type %T\n", parsedPr)
}
