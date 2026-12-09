package nodeagent

import (
	"database/sql"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
)

func reservePortMappings(tx *sql.Tx, id string, ports []core.PortMapping) error {
	if core.ValidatePortMappings(ports) != nil {
		return errors.New("invalid complete port allocation")
	}
	for _, mapping := range ports {
		if _, err := tx.Exec("INSERT INTO binding_ports(id,guest_port,host_port) VALUES(?,?,?)", id, mapping.GuestPort, mapping.HostPort); err != nil {
			return err
		}
	}
	return nil
}
func releasePortMappings(tx *sql.Tx, id string) error {
	_, err := tx.Exec("DELETE FROM binding_ports WHERE id=?", id)
	return err
}
func terminalBinding(tx *sql.Tx, id, phase string) error {
	if _, err := tx.Exec("UPDATE bindings SET phase=? WHERE id=?", phase, id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM integrity_fences WHERE id=?", id); err != nil {
		return err
	}
	return releasePortMappings(tx, id)
}
