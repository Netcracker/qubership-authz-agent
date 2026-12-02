package policyir

type Finding struct {
	Where Text
	Text  Text
}

type node struct{ label string }

func (n *node) String() string { return n.label }

func findings(where *node, text string) []Finding {
	return []Finding{
		{Where: Text(where.String()), Text: Clip(text)}, // want `a Text is built by the constructors in policyir/note.go`
		{Where: Clip(where.String()), Text: Text("a constant")},
		{Where: "a constant", Text: Clip(text) + "x"}, // want `the \+ of a Text keeps both texts whole`
	}
}
