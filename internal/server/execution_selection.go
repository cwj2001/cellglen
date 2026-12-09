package server

import (
	"errors"
	"time"
)

const (
	preferredLocalOutstanding = 1
	selectionHintLifetime     = 2 * time.Minute
	maxSelectionHints         = 4096
	selectionExpiryBatch      = 32
)

// Hints describe controller-local work, never execution custody. The heap and
// exact token index share router.mu with selection and per-owner counts. Values
// live in the bounded heap; only the returned completion closure allocates per
// selection. There are no per-hint goroutines, timers, or all-hint scans.
type selectionHint struct {
	token   uint64
	node    *executionNode
	expires time.Time
}

// trackSelection requires router.mu, including across the owner choice. Token
// exhaustion refuses rather than ever reusing the identity of a late callback.
func (d *executionRouter) trackSelection(node *executionNode) (func(), error) {
	if len(d.selections) >= maxSelectionHints || d.nextSelection == ^uint64(0) {
		return nil, errors.New("automatic selection work limit reached")
	}
	if d.selectionIndex == nil {
		d.selectionIndex = make(map[uint64]int)
	}
	d.nextSelection++
	token := d.nextSelection
	d.selectionIndex[token] = len(d.selections)
	d.selections = append(d.selections, selectionHint{token: token, node: node, expires: time.Now().Add(selectionHintLifetime)})
	node.outstanding++
	d.selectionUp(len(d.selections) - 1)
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if index, ok := d.selectionIndex[token]; ok {
			d.removeSelection(index)
		}
	}, nil
}

// Lazy expiry has a fixed work bound. An expired backlog may conservatively
// refuse one selection at the cap; future selections continue draining it.
func (d *executionRouter) expireSelections(now time.Time) {
	for range selectionExpiryBatch {
		if len(d.selections) == 0 || d.selections[0].expires.After(now) {
			return
		}
		d.removeSelection(0)
	}
}

func (d *executionRouter) swapSelections(a, b int) {
	d.selections[a], d.selections[b] = d.selections[b], d.selections[a]
	d.selectionIndex[d.selections[a].token] = a
	d.selectionIndex[d.selections[b].token] = b
}

func (d *executionRouter) selectionUp(index int) {
	for index > 0 {
		parent := (index - 1) / 2
		if !d.selections[index].expires.Before(d.selections[parent].expires) {
			return
		}
		d.swapSelections(index, parent)
		index = parent
	}
}

func (d *executionRouter) selectionDown(index int) {
	for {
		child := index*2 + 1
		if child >= len(d.selections) {
			return
		}
		if right := child + 1; right < len(d.selections) && d.selections[right].expires.Before(d.selections[child].expires) {
			child = right
		}
		if !d.selections[child].expires.Before(d.selections[index].expires) {
			return
		}
		d.swapSelections(index, child)
		index = child
	}
}

func (d *executionRouter) removeSelection(index int) {
	last := len(d.selections) - 1
	hint := d.selections[index]
	if index != last {
		d.swapSelections(index, last)
	}
	d.selections[last] = selectionHint{}
	d.selections = d.selections[:last]
	delete(d.selectionIndex, hint.token)
	hint.node.outstanding--
	if index < last {
		if index > 0 && d.selections[index].expires.Before(d.selections[(index-1)/2].expires) {
			d.selectionUp(index)
		} else {
			d.selectionDown(index)
		}
	}
}
