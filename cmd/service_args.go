package cmd

import "strings"

// splitServiceArgs returns the command line the Windows service should run:
// the given args minus the install/uninstall toggles and minus any API key,
// which is returned separately so it can go to the protected key file rather
// than the service's ImagePath (readable in the registry and process list).
func splitServiceArgs(args []string) (clean []string, apiKey string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--install", "-install", "--uninstall", "-uninstall":
			continue
		case "--api-key", "-api-key":
			if i+1 < len(args) {
				apiKey = args[i+1]
				i++
			}
			continue
		}
		if v, ok := strings.CutPrefix(a, "--api-key="); ok {
			apiKey = v
			continue
		}
		if v, ok := strings.CutPrefix(a, "-api-key="); ok {
			apiKey = v
			continue
		}
		clean = append(clean, a)
	}
	return clean, apiKey
}

// argsHaveFlag reports whether args contain -name or --name (with or
// without =value).
func argsHaveFlag(args []string, name string) bool {
	for _, a := range args {
		a = strings.TrimLeft(a, "-")
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}
