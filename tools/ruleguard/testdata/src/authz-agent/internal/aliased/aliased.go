package aliased

import ir "authz-agent/internal/policyir"

// A file may import policyir under another name; the conversion is still one.
func aliased(set string) (ir.Text, ir.Text) {
	return ir.Text(set), ir.Clip(set) // want `a Text is built by the constructors`
}
