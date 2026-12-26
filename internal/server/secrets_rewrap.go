package server

import (
	"context"
	"errors"
	"net/http"
)

var errSecretRewrap = errors.New("secret vault rewrap failed")

type secretRewrap struct {
	id         string
	ciphertext []byte
}

func (v *secretVault) rewrapRecord(id, name string, version int64, ciphertext []byte) ([]byte, error) {
	aad := secretAAD(id, name, version)
	v.keyMu.RLock()
	defer v.keyMu.RUnlock()
	plain, current, err := v.keyring.Open(ciphertext, aad)
	if err != nil {
		return nil, errSecretRewrap
	}
	defer clear(plain)
	if current {
		return nil, nil
	}
	next, err := v.keyring.Seal(plain, aad)
	if err != nil {
		return nil, errSecretRewrap
	}
	return next, nil
}

// Rewrap authenticates stored ciphertext and changes only its encryption, not
// the logical secret version, metadata, or timestamps. One unreadable row
// aborts the operation without publishing any rewrapped rows.
func (v *secretVault) Rewrap(ctx context.Context) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.reloadKeyringLocked(); err != nil {
		return 0, errSecretRewrap
	}
	var changed []secretRewrap
	if v.db == nil {
		for id, rec := range v.mem {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			ct, err := v.rewrapRecord(id, rec.info.Name, rec.info.CurrentVersion, rec.ciphertext)
			if err != nil {
				return 0, err
			}
			if ct != nil {
				changed = append(changed, secretRewrap{id, ct})
			}
		}
		for _, c := range changed {
			rec := v.mem[c.id]
			clear(rec.ciphertext)
			rec.ciphertext = c.ciphertext
		}
		return len(changed), nil
	}

	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, errSecretRewrap
	}
	defer tx.Rollback()
	query := "SELECT secret_id,name,current_version,ciphertext FROM cluster_secrets ORDER BY secret_id"
	if v.postgres {
		// Serialize with concurrent replicas' UPDATE/DELETE operations.
		query += " FOR UPDATE"
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return 0, errSecretRewrap
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		var version int64
		var ciphertext []byte
		if err := rows.Scan(&id, &name, &version, &ciphertext); err != nil {
			return 0, errSecretRewrap
		}
		ct, err := v.rewrapRecord(id, name, version, ciphertext)
		if err != nil {
			return 0, err
		}
		if ct != nil {
			changed = append(changed, secretRewrap{id, ct})
		}
	}
	if err := rows.Err(); err != nil {
		return 0, errSecretRewrap
	}
	for _, c := range changed {
		if _, err := tx.ExecContext(ctx, v.q("UPDATE cluster_secrets SET ciphertext=? WHERE secret_id=?"), c.ciphertext, c.id); err != nil {
			return 0, errSecretRewrap
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, errSecretRewrap
	}
	return len(changed), nil
}

func (s *sandboxGateway) rewrapSecrets(w http.ResponseWriter, r *http.Request) {
	if s.secrets == nil {
		reject(w, http.StatusServiceUnavailable, "secret store unavailable")
		return
	}
	if err := emptyBody(w, r); err != nil {
		reject(w, http.StatusBadRequest, "invalid secret rewrap request")
		return
	}
	count, err := s.secrets.Rewrap(r.Context())
	if err != nil {
		s.secretError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Rewrapped int `json:"rewrapped"`
	}{count})
}
