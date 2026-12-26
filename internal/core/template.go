package core

import "regexp"

var staticTemplateID = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}|tpl-[0-9a-f]{64})$`)

// ValidStaticTemplateID reports whether id can name a configured template.
// Static IDs may contain dots; managed template paths use a separate grammar.
func ValidStaticTemplateID(id string) bool {
	return staticTemplateID.MatchString(id) && !IsSnapshotID(id)
}
