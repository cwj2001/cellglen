package nodeagent

import "github.com/cwj2001/cellglen/internal/core"

// selectedStorage validates persisted selection without defaulting. Only public
// fresh callers may resolve an omitted binding from deployment configuration.
func (a *Agent) selectedStorage(mode, bindingID string) (core.Storage, bool) {
	if core.ValidateStorageMode(mode, bindingID) != nil {
		return core.Storage{}, false
	}
	if mode == "none" {
		return core.Storage{}, true
	}
	storage, ok := a.storageBindings[bindingID]
	return storage, ok
}
