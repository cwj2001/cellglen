package buildinfo_test

import (
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/buildinfo"
)

type versionArgumentValues struct {
	version   bool
	config    string
	operation string
	stopped   bool
}

func newVersionArgumentFlags() (*flag.FlagSet, *versionArgumentValues) {
	fs := flag.NewFlagSet("argument-preservation", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	values := new(versionArgumentValues)
	fs.BoolVar(&values.version, "version", false, "compiled identity")
	fs.StringVar(&values.config, "config", "", "private configuration")
	fs.StringVar(&values.operation, "operation", "", "operation identifier")
	fs.BoolVar(&values.stopped, "controller-stopped", false, "operational acknowledgement")
	return fs, values
}

func TestCheckVersionArgsRejectsMixedRequestsBeforeParsing(t *testing.T) {
	for _, args := range [][]string{
		{"--help", "--version"},
		{"--version", "--help"},
		{"-h", "-version"},
		{"--config", "private-config", "positional", "--version"},
		{"--config", "private-config", "--", "--version"},
		{"positional", "--operation", "--version"},
		{"--", "--config", "-version=false"},
		{"--version=false", "--config=private-config"},
		{"--controller-stopped", "--version"},
		{"--version", "--version"},
		{"--unknown", "--version"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			fs, values := newVersionArgumentFlags()
			original := append([]string(nil), args...)
			if err := buildinfo.CheckVersionArgs(fs, args); err == nil {
				t.Fatal("mixed version request reached flag parsing")
			}
			if fs.Parsed() || *values != (versionArgumentValues{}) || !reflect.DeepEqual(args, original) {
				t.Fatal("preflight changed arguments or flag state")
			}
		})
	}
}

func TestCheckVersionArgsPreservesFlagValuesAndNormalParsing(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--version"},
		{"-version=false"},
		{"--version=not-a-boolean"},
		{"--operation", "--version"},
		{"--operation", "-version=false"},
		{"--config", "-version"},
		{"--operation=--version"},
		{"--operation=--version", "--config", "--version"},
		{"--controller-stopped", "--operation", "--version"},
		{"--operation", "--", "--config", "private-config"},
		{"--config", "private-config", "positional"},
		{"positional", "--operation=--version"},
		{"--", "--operation=--version"},
		{"--help"},
		{"-h"},
		{"--unknown"},
		{"--config"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			baseline, wantValues := newVersionArgumentFlags()
			guarded, gotValues := newVersionArgumentFlags()
			wantErr := baseline.Parse(args)
			if err := buildinfo.CheckVersionArgs(guarded, args); err != nil {
				t.Fatalf("ordinary invocation was rejected: %v", err)
			}
			gotErr := guarded.Parse(args)
			if (gotErr == nil) != (wantErr == nil) || gotErr != nil && gotErr.Error() != wantErr.Error() {
				t.Fatalf("parser error changed: got %v; want %v", gotErr, wantErr)
			}
			if *gotValues != *wantValues || !reflect.DeepEqual(guarded.Args(), baseline.Args()) {
				t.Fatalf("argument meaning changed: got %+v %q; want %+v %q", *gotValues, guarded.Args(), *wantValues, baseline.Args())
			}
		})
	}
}
