// Command scheff-secrets keeps Scheff of Staff's secrets in one
// encrypted store on the server and renders them for the services,
// without a value ever being shown, printed or put on a command line.
//
// This is the scaffold: the store and its commands land next (design:
// scheff-of-staff docs/secrets.md, phase S2).
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

const usage = `scheff-secrets: Scheff of Staff's secrets, kept encrypted on the server.

Usage:
  scheff-secrets version    print the version
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, version)
		return 0
	}
	fmt.Fprint(stderr, usage)
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
