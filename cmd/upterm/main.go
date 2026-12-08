// Command upterm is the upterm command line, with the commands of Upterm
// Cloud, an optional managed service, composed in.
package main

import (
	"os"

	"github.com/owenthereal/upterm/cloud/cli"
	"github.com/owenthereal/upterm/cmd/upterm/command"
)

func main() {
	os.Exit(command.MainWith(cli.Extension()))
}
