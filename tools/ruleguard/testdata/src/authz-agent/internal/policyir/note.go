// Package policyir stands in for the package that owns Text: its
// constructors, in this file, may convert and concatenate.
package policyir

type Text string

func Clip(s string) Text {
	if len(s) > 64 {
		s = s[:64]
	}
	return Text(s)
}

func Join(a, b Text) Text { return a + b }
