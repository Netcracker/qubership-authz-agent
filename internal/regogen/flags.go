package regogen

import "fmt"

// nodeFlag names a fact about a node that the generator writes a rule for.
//
// Where an unknown value reaches a node, its value on a request is one of
// several outcomes (permit, deny, not applicable), and two bounds enclose
// them. The lo bound has a permit where the node permits for sure and a
// denial where it may deny; the hi bound has a permit where the node may
// permit and a denial where it denies for sure. Where no unknown value
// reaches the node the two bounds coincide. Most flags are one outcome of
// one bound; onFailedRail and dependsOnUnknown are facts of their own.
type nodeFlag struct {
	// hi selects the hi bound; otherwise the flag is of the lo bound.
	hi bool
	// out is the outcome the flag holds for.
	out outcome
	// targets is how the flag reads a target that is unknown on the request.
	targets targetReading
}

// targetReading is how a [nodeFlag] reads a target that is unknown through a
// failed source.
type targetReading uint8

const (
	// failedByR10 reads the target as ADR-0099 R10 does: the node denies where
	// it can deny, and is not applicable elsewhere.
	failedByR10 targetReading = iota
	// failedAsFalse reads the target as false, so the node does not apply.
	failedAsFalse
	// failedAsAny reads the target as either true or false, whatever the
	// other targets are, as every other unknown target. Only a flag of the hi
	// bound has this reading: with it the two bounds enclose the decision for
	// every value of each unknown value (ADR-0098 R2).
	failedAsAny
)

// outcome is what a [nodeFlag] holds for.
type outcome uint8

const (
	// outPermit is the node's permit.
	outPermit outcome = iota
	// outDeny is the node's denial.
	outDeny
	// outNotApplicable is the node's not applicable; no flag holds for it, and
	// an algorithm row names it.
	outNotApplicable
	// outFails is a denial over a failed value at or below the node.
	outFails
	// outUnknown is a value of the node that may depend on an unknown
	// value that did not fail.
	outUnknown
)

var (
	// surePermit holds where the node permits for sure.
	surePermit = nodeFlag{out: outPermit}
	// mayDeny holds where the node may deny.
	mayDeny = nodeFlag{out: outDeny}
	// mayPermit holds where the node may permit.
	mayPermit = nodeFlag{hi: true, out: outPermit}
	// sureDeny holds where the node denies for sure.
	sureDeny = nodeFlag{hi: true, out: outDeny}
	// surePermitSkipFailed is surePermit with each target over a failed
	// source read as false.
	surePermitSkipFailed = nodeFlag{out: outPermit, targets: failedAsFalse}
	// mayDenySkipFailed is mayDeny with each target over a failed source read
	// as false.
	mayDenySkipFailed = nodeFlag{out: outDeny, targets: failedAsFalse}
	// mayPermitSkipFailed is mayPermit with each target over a failed source
	// read as false.
	mayPermitSkipFailed = nodeFlag{hi: true, out: outPermit, targets: failedAsFalse}
	// sureDenySkipFailed is sureDeny with each target over a failed source
	// read as false.
	sureDenySkipFailed = nodeFlag{hi: true, out: outDeny, targets: failedAsFalse}
	// mayPermitAnyValue holds where the node permits for some value of the
	// unknown values at and below it, failed or not.
	mayPermitAnyValue = nodeFlag{hi: true, out: outPermit, targets: failedAsAny}
	// sureDenyAnyValue holds where the node denies for every value of the
	// unknown values at and below it, failed or not.
	sureDenyAnyValue = nodeFlag{hi: true, out: outDeny, targets: failedAsAny}
	// onFailedRail holds where the node, or a node below it, applies and has
	// a failed value, or where a rule at or below it applies with a condition
	// unknown through a failed value: the node denies the resource over a
	// failure (the failed rail).
	onFailedRail = nodeFlag{out: outFails}
	// dependsOnUnknown holds where the value of the node, a permit or a
	// denial, may depend on an unknown value that did not fail.
	dependsOnUnknown = nodeFlag{hi: true, out: outUnknown}
)

// flagNames are the names of the flags in the rules of a module.
var flagNames = map[nodeFlag]string{
	surePermit:           "surePermit",
	mayDeny:              "mayDeny",
	mayPermit:            "mayPermit",
	sureDeny:             "sureDeny",
	surePermitSkipFailed: "surePermitSkipFailed",
	mayDenySkipFailed:    "mayDenySkipFailed",
	mayPermitSkipFailed:  "mayPermitSkipFailed",
	sureDenySkipFailed:   "sureDenySkipFailed",
	mayPermitAnyValue:    "mayPermitAnyValue",
	sureDenyAnyValue:     "sureDenyAnyValue",
	onFailedRail:         "onFailedRail",
	dependsOnUnknown:     "dependsOnUnknown",
}

// String returns the name of f in the rules of a module.
func (f nodeFlag) String() string {
	if s, ok := flagNames[f]; ok {
		return s
	}
	return fmt.Sprintf("flag(%t,%d,%d)", f.hi, f.out, f.targets)
}

// lo returns the flag of the lo bound for the outcome of f. The lo bound has no
// reading failedAsAny: reading a target by ADR-0099 R10 already gives the
// least permit and the greatest denial of its values.
func (f nodeFlag) lo() nodeFlag {
	f.hi = false
	if f.targets == failedAsAny {
		f.targets = failedByR10
	}
	return f
}

// plain returns f with each target over a failed source read as ADR-0099
// R10 reads it.
func (f nodeFlag) plain() nodeFlag {
	f.targets = failedByR10
	return f
}

// of returns the flag of the bound of f for outcome o, with the same reading
// of failed targets: the flag of a child that [gen.inner] combines into f.
func (f nodeFlag) of(o outcome) nodeFlag {
	f.out = o
	return f
}
