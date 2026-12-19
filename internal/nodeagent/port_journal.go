package nodeagent

import (
	"database/sql"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"slices"
)

func reservePortMappings(tx *sql.Tx, id string, ports []core.PortMapping) error {
	if core.ValidateGuestPortMappings(ports) != nil {
		return errors.New("invalid complete port allocation")
	}
	if core.IsDirectPortMappings(ports) {
		return nil
	}
	for _, mapping := range ports {
		if _, err := tx.Exec("INSERT INTO binding_ports(id,guest_port,host_port) VALUES(?,?,?)", id, mapping.GuestPort, mapping.HostPort); err != nil {
			return err
		}
	}
	return nil
}

// The v8 journal stores only real host reservations in binding_ports. A
// direct binding's complete guest list lives in the instance payload.
const bindingPortsQuery = "SELECT guest_port,host_port FROM binding_ports WHERE id=? ORDER BY guest_port"

func readBindingPorts(db agentSchemaReader, id string) ([]core.PortMapping, error) {
	return scanBindingPorts(db.Query(bindingPortsQuery, id))
}

func scanBindingPorts(rows *sql.Rows, err error) ([]core.PortMapping, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ports []core.PortMapping
	for rows.Next() {
		var p core.PortMapping
		if err := rows.Scan(&p.GuestPort, &p.HostPort); err != nil {
			return nil, err
		}
		ports = append(ports, p)
	}
	return ports, rows.Err()
}

func (a *Agent) matchesPortReservationLocked(id string, ports, rows []core.PortMapping) bool {
	if !a.validAllocatedPorts(ports) || !slices.Equal(ports, a.reservedPorts[id]) {
		return false
	}
	if core.IsDirectPortMappings(ports) {
		return len(rows) == 0
	}
	return slices.Equal(ports, rows)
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
