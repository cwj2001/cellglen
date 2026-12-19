package main

import (
	"context"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/google/nftables"
)

func readAuditCountersNetlink(ctx context.Context) (uint64, uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, err := newNFTablesConn(nftables.WithSockOptions(withNFTContextDeadline(ctx)))
	if err != nil {
		return 0, 0, err
	}
	defer conn.CloseLasting()
	objects, err := conn.GetObjects(&nftables.Table{Family: nftables.TableFamilyINet, Name: egressdns.NFTTableName})
	if err != nil {
		return 0, 0, err
	}
	return auditCounterValues(objects)
}

func auditCounterValues(objects []nftables.Obj) (denied, suppressed uint64, err error) {
	if len(objects) > 8 {
		return 0, 0, errors.New("invalid counters")
	}
	seen := make(map[string]bool, len(objects))
	for _, obj := range objects {
		c, ok := obj.(*nftables.CounterObj)
		if !ok || c == nil || c.Table == nil || c.Table.Family != nftables.TableFamilyINet || c.Table.Name != egressdns.NFTTableName || seen[c.Name] {
			return 0, 0, errors.New("invalid scoped counter")
		}
		seen[c.Name] = true
		switch c.Name {
		case "denied_packets":
			denied = c.Packets
		case "audit_suppressed":
			suppressed = c.Packets
		case "allowed_flows":
		default:
			return 0, 0, errors.New("unexpected counter name")
		}
	}
	if !seen["denied_packets"] || !seen["audit_suppressed"] {
		return 0, 0, errors.New("missing audit counter")
	}
	return denied, suppressed, nil
}
