//go:build windows

package main

import "golang.org/x/sys/windows/registry"

// agentRegistryKey is written by the agent MSI with a DACL restricted to
// SYSTEM and Administrators.
const agentRegistryKey = `SOFTWARE\ZDS\Agent`

// registryAPIKey checks the 64-bit view first, then the 32-bit view in case
// the MSI was built for x86 and wrote under WOW6432Node.
func registryAPIKey() (string, string) {
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, agentRegistryKey, registry.QUERY_VALUE|view)
		if err != nil {
			continue
		}
		v, _, err := k.GetStringValue("ApiKey")
		k.Close()
		if err == nil && v != "" {
			return v, `registry HKLM\` + agentRegistryKey
		}
	}
	return "", ""
}
