package ebpf

import (
	"bytes"
	"testing"

	cilium "github.com/cilium/ebpf"

	"github.com/pkilar/cerberus/constants"
)

// The enclave's VSOCK CID and port live in exactly one place, the constants
// package. Each BPF program reads them from .rodata variables that the loader
// rewrites before the object is loaded, so no literal 16 or 5000 is compiled
// into either object.
func TestObjects_EnclaveTargetComesFromConstants(t *testing.T) {
	objects := map[string][]byte{
		"vsock_connect.bpf.o": programObject,
		"vsock_lsm.bpf.o":     lsmProgramObject,
	}
	want := map[string]uint32{
		"enclave_cid":  uint32(constants.EnclaveCID),
		"enclave_port": uint32(constants.EnclaveListeningPort),
	}

	for objName, obj := range objects {
		t.Run(objName, func(t *testing.T) {
			spec, err := cilium.LoadCollectionSpecFromReader(bytes.NewReader(obj))
			if err != nil {
				t.Fatalf("LoadCollectionSpecFromReader: %v", err)
			}
			if _, ok := spec.Maps[".rodata"]; !ok {
				t.Fatalf("object has no .rodata map; got %v", specMapNames(spec))
			}

			// Before the loader runs, the compiled-in value must NOT already be
			// the real target: otherwise rewriting would be a no-op and the C
			// source would still be a second copy of the constant.
			for name, w := range want {
				v, ok := spec.Variables[name]
				if !ok {
					t.Fatalf("object has no %s variable; got %v", name, specVariableNames(spec))
				}
				if !v.Constant() {
					t.Errorf("%s is in section %q, want a read-only (const) section", name, v.SectionName)
				}
				var compiled uint32
				if err := v.Get(&compiled); err != nil {
					t.Fatalf("reading compiled-in %s: %v", name, err)
				}
				if compiled == w {
					t.Errorf("%s is compiled in as %d, the real value: the object carries its own copy of the constant", name, compiled)
				}
			}

			if err := setEnclaveConstants(spec); err != nil {
				t.Fatalf("setEnclaveConstants: %v", err)
			}
			for name, w := range want {
				var got uint32
				if err := spec.Variables[name].Get(&got); err != nil {
					t.Fatalf("reading %s after setEnclaveConstants: %v", name, err)
				}
				if got != w {
					t.Errorf("%s = %d after setEnclaveConstants, want %d from the constants package", name, got, w)
				}
			}
		})
	}
}

// A spec that lacks a variable must be refused, never silently loaded with the
// compiled-in default: a program comparing against the wrong target detects
// nothing.
func TestSetEnclaveConstants_RefusesSpecWithoutVariables(t *testing.T) {
	spec := &cilium.CollectionSpec{Variables: map[string]*cilium.VariableSpec{}}
	if err := setEnclaveConstants(spec); err == nil {
		t.Fatal("setEnclaveConstants accepted a spec with no enclave_cid/enclave_port variables")
	}
}

func specVariableNames(spec *cilium.CollectionSpec) []string {
	names := make([]string, 0, len(spec.Variables))
	for name := range spec.Variables {
		names = append(names, name)
	}
	return names
}
