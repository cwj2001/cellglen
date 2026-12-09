package worker

import (
	"errors"
	"sort"
)

// Deletion is leaf-first, but native group HEAD must first move to the oldest
// present owned ancestor. Native dependency and active-lease guards stay intact.
func (graph CheckpointGraph) DeletionOrder(missing map[string]CheckpointMember) ([]CheckpointMember, error) {
	members := make(map[string]CheckpointMember, len(graph.Members))
	names := make(map[string]bool, len(graph.Members))
	for _, member := range graph.Members {
		if _, exists := members[member.ID]; exists || names[member.Name] {
			return nil, errors.New("checkpoint graph identity duplicated")
		}
		members[member.ID] = member
		names[member.Name] = true
	}
	if _, exists := members[graph.HeadID]; !exists {
		return nil, errors.New("checkpoint graph head missing")
	}
	ancestors := make(map[string]bool, len(members))
	for id := graph.HeadID; id != ""; {
		member, exists := members[id]
		if !exists || ancestors[id] {
			return nil, errors.New("checkpoint parent closure missing or cyclic")
		}
		ancestors[id] = true
		id = member.ParentID
	}
	if len(ancestors) != len(members) {
		return nil, errors.New("checkpoint graph contains a disconnected unowned lineage")
	}
	depths := make(map[string]int, len(members))
	visiting := make(map[string]bool, len(members))
	var depth func(string) (int, error)
	depth = func(id string) (int, error) {
		if value, known := depths[id]; known {
			return value, nil
		}
		member, exists := members[id]
		if !exists || visiting[id] {
			return 0, errors.New("checkpoint parent closure missing or cyclic")
		}
		visiting[id] = true
		value := 0
		if member.ParentID != "" {
			parent, err := depth(member.ParentID)
			if err != nil {
				return 0, err
			}
			value = parent + 1
		}
		visiting[id] = false
		depths[id] = value
		return value, nil
	}
	order := make([]CheckpointMember, 0, len(graph.Members))
	for _, member := range graph.Members {
		if _, err := depth(member.ID); err != nil {
			return nil, err
		}
		if _, absent := missing[member.Name]; !absent {
			order = append(order, member)
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if depths[order[i].ID] != depths[order[j].ID] {
			return depths[order[i].ID] > depths[order[j].ID]
		}
		return order[i].ID < order[j].ID
	})
	return order, nil
}
