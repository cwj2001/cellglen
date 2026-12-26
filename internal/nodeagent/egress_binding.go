package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type egressSlotBinding struct {
	Version   int                        `json:"version"`
	SandboxID string                     `json:"sandboxId"`
	Owner     core.ExecutionOwner        `json:"owner"`
	Receipt   firecracker.NetworkReceipt `json:"receipt"`
}

// BindEgressReceipt records applied helper identity without changing admission or
// execution ownership. Audit observations cannot manufacture this binding.
func (a *Agent) BindEgressReceipt(id string, slot int, receipt firecracker.NetworkReceipt) error {
	if slot < 1 || slot > 32767 || receipt.Validate() != nil {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("invalid egress receipt"))
	}
	if a.selfFenced.Load() {
		return ErrClosed
	}
	return a.journal.batcher.Do(context.Background(), a.journal.db, func(tx *sql.Tx) error {
		if a.selfFenced.Load() {
			return ErrClosed
		}
		var raw []byte
		var phase string
		var instance instanceDTO
		err := tx.QueryRow("SELECT payload,phase FROM bindings WHERE id=? AND kind='instance'", id).Scan(&raw, &phase)
		if err != nil || bindingTerminal(phase) || json.Unmarshal(raw, &instance) != nil || instance.ID != id || instance.Egress.Digest != receipt.PolicyDigest || instance.Owner != a.owner(instance.Owner.Generation) {
			return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("egress receipt binding mismatch"))
		}
		encoded, err := json.Marshal(egressSlotBinding{1, id, instance.Owner, receipt})
		if err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", "egressSlot:"+strconv.Itoa(slot), encoded)
		return err
	})
}

func (a *Agent) egressBindingForSlot(slot int, birth string) (sandboxID string, policyDigest string, ok bool) {
	if slot < 1 || slot > 32767 || birth == "" {
		return "", "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var raw []byte
	if a.journal.reader().QueryRow("SELECT value FROM authority WHERE key=?", "egressSlot:"+strconv.Itoa(slot)).Scan(&raw) != nil {
		return "", "", false
	}
	var binding egressSlotBinding
	if strictPersisted(raw, &binding) != nil || binding.Version != 1 || binding.Receipt.Validate() != nil || binding.Receipt.Birth != birth {
		return "", "", false
	}
	instance, phase, err := a.journal.instance(binding.SandboxID)
	if err != nil || bindingTerminal(phase) || instance.Owner != binding.Owner || instance.Egress.Digest != binding.Receipt.PolicyDigest {
		return "", "", false
	}
	return instance.ID, instance.Egress.Digest, true
}
