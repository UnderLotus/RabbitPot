package main

import (
	"fmt"
	"os"
	_ "time/tzdata"
)

var version = "v0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = runInit(os.Args[2:])
	case "render":
		err = runRender(os.Args[2:])
	case "check":
		err = runCheck(os.Args[2:])
	case "decoy":
		err = runDecoy(os.Args[2:])
	case "arpwatch":
		err = runARPWatch(os.Args[2:])
	case "alert":
		err = runAlert(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("rabbitpot %s\n", version)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `RabbitPot - lightweight passive multi-decoy LAN honeypot

Usage:
  rabbitpot init   [flags]   Generate decoys.yaml, docker-compose.yml, and .env.example
  rabbitpot render [flags]   Re-render docker-compose.yml and log dirs from an existing decoys.yaml
  rabbitpot check  [flags]   Re-scan LAN for conflicts against decoys.yaml (--fix re-rolls collisions)
  rabbitpot decoy    [flags]   Run listeners for a single configured decoy
  rabbitpot arpwatch [flags]   Passively detect L2 ARP IP conflicts against decoys.yaml
  rabbitpot alert    [flags]   Tail decoy JSONL logs, aggregate, and send alerts
  rabbitpot version          Print version`)
}
