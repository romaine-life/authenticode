package main

import (
	"crypto/x509"
	"fmt"
	"os"
)

func main() {
	for _, f := range os.Args[1:] {
		b, _ := os.ReadFile(f)
		_, err := x509.ParseCertificate(b)
		fmt.Println(f, err)
	}
}
