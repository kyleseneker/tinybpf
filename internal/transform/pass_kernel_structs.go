package transform

import (
	"strconv"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// bpfKernelStructs maps each bpf package type that is a kernel struct the verifier finds by name to the struct's name.
var bpfKernelStructs = map[string]string{
	bpfPackage + ".BpfSpinLock": "bpf_spin_lock",
}

// kernelStructsModule gives each bpf package type that is a kernel struct, such as BpfSpinLock, its kernel name in
// BTF, and points the struct members of its type at the struct itself rather than at its typedef. The verifier finds a
// bpf_spin_lock in a map value as a member whose type is a struct of that name, and older kernels do not look through
// the typedef TinyGo makes of every named Go type.
func kernelStructsModule(m *ir.Module) {
	metaByID := metadataByID(m)
	structFor := make(map[string]string) // a typedef's reference to the struct it names
	for _, mn := range m.MetadataNodes {
		kernelName, ok := bpfKernelStructs[mn.Fields["name"]]
		if !ok || mn.Kind != "DIDerivedType" || mn.Fields["tag"] != "DW_TAG_typedef" {
			continue
		}
		comp := metaByID[parseMetaID(mn.Fields["baseType"])]
		if comp == nil || comp.Kind != "DICompositeType" {
			continue
		}
		mn.SetString("name", kernelName)
		comp.SetString("name", kernelName)
		structFor["!"+strconv.Itoa(mn.ID)] = "!" + strconv.Itoa(comp.ID)
	}
	if len(structFor) == 0 {
		return
	}
	for _, mn := range m.MetadataNodes {
		if mn.Kind != "DIDerivedType" || mn.Fields["tag"] != "DW_TAG_member" {
			continue
		}
		if comp, ok := structFor[mn.Fields["baseType"]]; ok {
			mn.SetValue("baseType", comp)
		}
	}
}
