package cli

import (
	"os"
	"testing"
)

func TestReceiptPersistence(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("XDG_STATE_HOME", dir)
	f, path, e := newReceipt(operation{Version: 1, CLIOperationID: "test", State: "dispatch_recorded"}, "")
	if e != nil {
		t.Fatalf("persist %s: %v", path, e)
	}
	f.Close()
}
