package regogen

import (
	"fmt"

	"authz-agent/internal/policyir"
)

type Rejection struct {
	Where policyir.Text
	Text  policyir.Text
}

type Failure struct {
	Set, Policy, PIP, Reason policyir.Text
}

// The constructions below are the ones each kept the whole text of the export
// before Text existed, written in the one form that compiles against it.
func formerMembers(where, set, policy, pip string, err error) ([]Rejection, []Failure, policyir.Text) {
	rej := []Rejection{
		{Where: policyir.Text(where), Text: policyir.Clip(err.Error())}, // want `a Text is built by the constructors`
		{Where: policyir.Clip(where), Text: policyir.Text(err.Error())}, // want `a Text is built by the constructors`
	}
	fails := []Failure{
		{Set: policyir.Text(set), Reason: "isolated"},                                          // want `a Text is built by the constructors`
		{Set: policyir.Clip(set), Policy: policyir.Text(policy)},                               // want `a Text is built by the constructors`
		{Set: policyir.Clip(set), PIP: policyir.Text(pip)},                                     // want `a Text is built by the constructors`
		{Set: policyir.Clip(set), Reason: policyir.Text(fmt.Sprintf("the parameter %s", pip))}, // want `a Text is built by the constructors`
	}
	path := "set " + policyir.Clip(set) // want `the \+ of a Text keeps both texts whole`
	path += policyir.Clip(policy)       // want `the \+ of a Text keeps both texts whole`
	return rej, fails, path
}

func controls(where, set string, t policyir.Text) (Failure, string, policyir.Text) {
	const reason = "not declared"
	f := Failure{Set: policyir.Clip(set), PIP: policyir.Join(t, t), Reason: reason}
	g := policyir.Text(t)
	return f, "set " + string(t) + where, g
}
