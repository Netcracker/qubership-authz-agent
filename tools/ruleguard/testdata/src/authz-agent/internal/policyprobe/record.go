package policyprobe

import rg "authz-agent/internal/regogen"

func recordOutsideThePackage(p *rg.Record) rg.Record {
	r := rg.Record{State: "BOGUS"} // want `a Record is built only by record in project.go`
	r.State = "X"                  // want `a Record is built only by record in project.go`
	p.Value = 1                    // want `a Record is built only by record in project.go`
	return r
}

// Record is a type of this package that shares only its name with the record
// of an operand.
type Record struct{ State string }

func ownRecord() Record {
	r := Record{State: "X"}
	r.State = "Y"
	return r
}
