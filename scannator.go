package main

import (
	"os"

	"github.com/erennuygun/scannator/internal/cli"
)

var version = "3.0.0-dev"

func main() { os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, version)) }
