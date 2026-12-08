// Command uptermtest is the upterm command line for cloud/cli's tests:
// cmd/upterm's main, upterm composed with the Upterm Cloud command line,
// trusting the test's certificate authority too, so that it reaches an
// Upterm Cloud control plane served on loopback. upterm host re-runs this
// same binary as its session daemon, which trusts the same authority.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"

	"github.com/owenthereal/upterm/cloud/cli"
	"github.com/owenthereal/upterm/cmd/upterm/command"
)

// caFileVariable names the PEM file of the test's certificate authority.
const caFileVariable = "UPTERMTEST_CA_FILE"

func main() {
	if path := os.Getenv(caFileVariable); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "uptermtest:", err)
			os.Exit(2)
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "uptermtest: no certificate in", path)
			os.Exit(2)
		}
		http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	os.Exit(command.MainWith(cli.Extension()))
}
