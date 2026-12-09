package nodeagent

// Called under node authority lock. Terminal historical records confer no
// execution responsibility, while an unfinished independent publication still
// owns private delivery/receipt custody even after every local binding ends.
func (a *Agent) hasAuthorityResponsibility() (bool, error) {

	var retained bool
	err := a.journal.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM bindings WHERE phase NOT IN ('removed','cancelled')) OR EXISTS(SELECT 1 FROM checkpoint_publications WHERE phase!='done') OR EXISTS(SELECT 1 FROM checkpoint_imports WHERE phase IN ('accepted','effect'))`).Scan(&retained)
	return retained, err
}
