//go:build windows

package secfile

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// ownerOnlySDDL builds a protected DACL (P = no inheritance from the parent)
// granting full control to SYSTEM, Administrators and the given user SID.
// OICI makes it inherit to children when applied to a directory.
func ownerOnlySDDL(userSID string, dir bool) string {
	inherit := ""
	if dir {
		inherit = "OICI"
	}
	return fmt.Sprintf("D:P(A;%[1]s;FA;;;SY)(A;%[1]s;FA;;;BA)(A;%[1]s;FA;;;%[2]s)", inherit, userSID)
}

func restrict(path string, dir bool) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("reading current user: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(ownerOnlySDDL(user.User.Sid.String(), dir))
	if err != nil {
		return fmt.Errorf("building security descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("reading DACL: %w", err)
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

func restrictDir(path string) error { return restrict(path, true) }

func restrictFile(path string) error { return restrict(path, false) }
