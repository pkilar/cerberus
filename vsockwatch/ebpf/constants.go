package ebpf

import (
	"fmt"

	cilium "github.com/cilium/ebpf"

	"github.com/pkilar/cerberus/constants"
)

// setEnclaveConstants rewrites the enclave target the BPF programs compare
// against (the `volatile const` enclave_cid / enclave_port .rodata variables in
// vsock_connect.c and vsock_lsm.c) from the constants package, so the Go
// constants are the single source of truth: neither object embeds its own copy
// of CID 16 / port 5000, and changing constants.* needs no C edit or rebuild.
//
// Must run on the CollectionSpec before NewCollection (rodata is frozen at
// load). A spec lacking either variable is refused rather than loaded with the
// compiled-in default, which is deliberately not the real target: a program
// matching the wrong destination silently detects nothing.
func setEnclaveConstants(spec *cilium.CollectionSpec) error {
	for _, c := range []struct {
		name  string
		value uint32
	}{
		{"enclave_cid", uint32(constants.EnclaveCID)},
		{"enclave_port", uint32(constants.EnclaveListeningPort)},
	} {
		v, ok := spec.Variables[c.name]
		if !ok {
			return fmt.Errorf("vsockwatch/ebpf: object has no %s variable to set from the constants package", c.name)
		}
		if err := v.Set(c.value); err != nil {
			return fmt.Errorf("vsockwatch/ebpf: setting %s: %w", c.name, err)
		}
	}
	return nil
}
