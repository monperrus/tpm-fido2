// Command tpm-fido2 is a FIDO2/CTAP2.1 security key (with passkeys) whose
// private keys live in the TPM. It appears to the system as a USB HID device
// through Linux uhid, so browsers and libfido2 use it like a hardware key.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/monperrus/tpm-fido2/ctap2"
	"github.com/monperrus/tpm-fido2/ctaphid"
	"github.com/monperrus/tpm-fido2/hiddev"
	"github.com/monperrus/tpm-fido2/presence"
	"github.com/monperrus/tpm-fido2/store"
	"github.com/monperrus/tpm-fido2/tpmkey"
)

func defaultStatePath() string {
	dir := os.Getenv("XDG_DATA_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dir, "tpm-fido2", "state")
}

func main() {
	tpmPath := flag.String("tpm", "/dev/tpmrm0", "TPM device")
	statePath := flag.String("state", defaultStatePath(), "encrypted state file (passkeys, PIN, counter)")
	pinentry := flag.String("pinentry", "", "pinentry program for presence prompts (default: auto-detect a GUI pinentry)")
	name := flag.String("name", "tpm-fido2", "HID device name")
	algorithms := flag.String("algorithms", "", "comma-separated algorithms offered for new credentials: "+algNames(tpmkey.Algs)+" (default: all the TPM supports)")
	debug := flag.Bool("debug", false, "log every CTAP request and its status (contains RP and user names)")
	autoPresence := flag.Bool("insecure-auto-presence", false, "approve every request without asking (TESTING ONLY)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags]\n\nRuns a TPM-backed FIDO2 security key as a virtual USB HID device until interrupted.\n\nFlags:\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	log.SetFlags(0)

	if err := run(*tpmPath, *statePath, *pinentry, *name, *algorithms, *autoPresence, *debug); err != nil {
		log.Fatalf("tpm-fido2: %v", err)
	}
}

func algNames(algs []tpmkey.Alg) string {
	names := make([]string, len(algs))
	for i, alg := range algs {
		names[i] = alg.String()
	}
	return strings.Join(names, ", ")
}

// enabledAlgorithms returns the algorithms to offer for new credentials: the
// ones named in list (comma-separated), or every one the TPM supports.
func enabledAlgorithms(tpm *tpmkey.TPM, list string) ([]tpmkey.Alg, error) {
	want := map[tpmkey.Alg]bool{}
	if list != "" {
		for _, name := range strings.Split(list, ",") {
			alg, err := tpmkey.ParseAlg(strings.TrimSpace(name))
			if err != nil {
				return nil, fmt.Errorf("-algorithms: %w (choose from %s)", err, algNames(tpmkey.Algs))
			}
			want[alg] = true
		}
	}
	var algs []tpmkey.Alg
	for _, alg := range tpmkey.Algs {
		if list != "" && !want[alg] {
			continue
		}
		ok, err := tpm.Supports(alg)
		if err != nil {
			return nil, fmt.Errorf("check TPM support for %v: %w", alg, err)
		}
		switch {
		case ok:
			algs = append(algs, alg)
		case list != "":
			return nil, fmt.Errorf("-algorithms: this TPM does not support %v (%s)", alg, alg.Description())
		default:
			log.Printf("tpm-fido2: %v not offered: this TPM does not support %s", alg, alg.Description())
		}
	}
	if len(algs) == 0 {
		return nil, fmt.Errorf("this TPM supports none of %s", algNames(tpmkey.Algs))
	}
	return algs, nil
}

func run(tpmPath, statePath, pinentryPath, name, algList string, autoPresence, debug bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	lock, err := store.Lock(statePath)
	if err != nil {
		return err
	}
	defer lock.Close()

	tpm, err := tpmkey.Open(tpmPath)
	if err != nil {
		return fmt.Errorf("open TPM: %w", err)
	}
	defer tpm.Close()
	algs, err := enabledAlgorithms(tpm, algList)
	if err != nil {
		return err
	}
	key, err := ctap2.StateKey(tpm)
	if err != nil {
		return fmt.Errorf("derive state key: %w", err)
	}
	st, err := store.Open(statePath, key)
	if err != nil {
		return err
	}

	var pres ctap2.Presence = &presence.Pinentry{Path: pinentryPath}
	if autoPresence {
		log.Printf("WARNING: --insecure-auto-presence: every request is approved without asking")
		pres = presence.Auto{}
	}
	auth, err := ctap2.New(tpm, st, pres, algs)
	if err != nil {
		return err
	}
	auth.Debug = debug

	dev, err := hiddev.Open(ctx, name)
	if err != nil {
		return fmt.Errorf("create uhid device: %w", err)
	}
	defer dev.Close()

	nctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	node, err := dev.HidrawNode(nctx)
	cancel()
	if err == nil {
		log.Printf("tpm-fido2: ready on %s", node)
	}

	err = ctaphid.NewServer(dev, auth).Run(ctx)
	if ctx.Err() != nil {
		return nil
	}
	return err
}
