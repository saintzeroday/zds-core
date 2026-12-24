package scanner

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

// adLDAPSearcher makes collection contracts testable with synthetic entries.
type adLDAPSearcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	SearchWithPaging(*ldap.SearchRequest, uint32) (*ldap.SearchResult, error)
}

// CollectADData connects to LDAP and gathers all security-relevant data.
func CollectADData(conn *ldap.Conn, baseDN string) (*ADData, error) {
	return collectADData(conn, baseDN)
}

func collectADData(conn adLDAPSearcher, baseDN string) (*ADData, error) {
	data := &ADData{
		BaseDN:     baseDN,
		Coverage:   map[string]ADCheckCoverage{},
		DomainFQDN: dnToFQDN(baseDN),
	}

	for _, check := range AllChecks() {
		data.Coverage[check.ID] = ADCheckCoverage{Reason: "unsupported_mapping"}
	}
	var err error
	data.Users, err = collectUsers(conn, baseDN)
	if err != nil {
		return nil, fmt.Errorf("collecting users: %w", err)
	}
	if len(data.Users) > 0 {
		for _, id := range []string{"ACCT-001", "ACCT-002", "ACCT-003", "ACCT-006", "KERB-003"} {
			data.Coverage[id] = ADCheckCoverage{Complete: true}
		}
		known := true
		for _, user := range data.Users {
			if user.Enabled && !user.encryptionTypesKnown {
				known = false
			}
		}
		for _, id := range []string{"KERB-002", "KERB-006"} {
			data.Coverage[id] = ADCheckCoverage{Complete: known, Reason: "missing_attribute"}
		}
	}
	data.Computers, err = collectComputers(conn, baseDN)
	if err != nil {
		return nil, fmt.Errorf("collecting computers: %w", err)
	}
	if len(data.Computers) > 0 {
		data.Coverage["DELEG-001"] = ADCheckCoverage{Complete: true}
	}
	data.Groups, err = collectGroups(conn, baseDN)
	if err != nil {
		return nil, fmt.Errorf("collecting groups: %w", err)
	}
	data.GPOs, err = collectGPOs(conn, baseDN)
	if err != nil {
		return nil, fmt.Errorf("collecting GPOs: %w", err)
	}
	data.CertTemplates, err = collectCertTemplates(conn, baseDN)
	if err != nil {
		// A denied/failed search does not prove ADCS is absent.
		data.CertTemplates = nil
		for _, id := range []string{"ADCS-001", "ADCS-002"} {
			data.Coverage[id] = ADCheckCoverage{Reason: "collection_failed"}
		}
	}
	data.CAs, err = collectCAs(conn, baseDN)
	if err != nil {
		data.CAs = nil
		for _, id := range []string{"ADCS-003", "ADCS-004"} {
			data.Coverage[id] = ADCheckCoverage{Reason: "collection_failed"}
		}
	}
	data.DomainPolicy, err = collectDomainPolicy(conn, baseDN)
	if err != nil {
		return nil, fmt.Errorf("collecting domain policy: %w", err)
	}

	data.Coverage["ACCT-007"] = ADCheckCoverage{Complete: true}
	data.Coverage["KERB-004"] = ADCheckCoverage{Complete: data.DomainPolicy.krbtgtKnown, Reason: "missing_attribute"}
	return data, nil
}

// DialLDAP connects to an LDAP server. If insecure is false, uses LDAPS (port 636).
func DialLDAP(server string, insecure bool) (*ldap.Conn, error) {
	if insecure {
		conn, err := ldap.DialURL(fmt.Sprintf("ldap://%s:389", server), ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
		if err != nil {
			return nil, fmt.Errorf("connecting to ldap://%s:389: %w", server, err)
		}
		conn.SetTimeout(30 * time.Second)
		return conn, nil
	}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldaps://%s:636", server),
		ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}),
		ldap.DialWithTLSConfig(&tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
			ServerName:         server,
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("connecting to ldaps://%s:636: %w", server, err)
	}
	conn.SetTimeout(30 * time.Second)
	return conn, nil
}

// BindLDAP authenticates to the LDAP server.
func BindLDAP(conn *ldap.Conn, user, password string) error {
	return conn.Bind(user, password)
}

func collectUsers(conn adLDAPSearcher, baseDN string) ([]ADUser, error) {
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectCategory=person)(objectClass=user))",
		[]string{
			"distinguishedName", "sAMAccountName", "userPrincipalName",
			"userAccountControl", "servicePrincipalName", "adminCount",
			"lastLogon", "memberOf", "msDS-SupportedEncryptionTypes",
		},
		nil,
	)
	result, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, err
	}

	var users []ADUser
	for _, entry := range result.Entries {
		uac, err := requiredADInteger(entry, "userAccountControl")
		if err != nil || uac < 0 || uac > 1<<32-1 {
			return nil, fmt.Errorf("required account control attribute unavailable")
		}
		encryption, encryptionErr := requiredADInteger(entry, "msDS-SupportedEncryptionTypes")
		users = append(users, ADUser{
			DN:                   entry.DN,
			SAMAccountName:       entry.GetAttributeValue("sAMAccountName"),
			UPN:                  entry.GetAttributeValue("userPrincipalName"),
			Enabled:              uac&0x02 == 0, // ACCOUNTDISABLE
			PasswordNeverExpires: uac&0x10000 != 0,
			PasswordNotRequired:  uac&0x20 != 0,
			PreAuthNotRequired:   uac&0x400000 != 0,
			ReversibleEncryption: uac&0x80 != 0,
			SPNs:                 entry.GetAttributeValues("servicePrincipalName"),
			AdminCount:           entry.GetAttributeValue("adminCount") == "1",
			LastLogon:            atoi64(entry.GetAttributeValue("lastLogon")),
			MemberOf:             entry.GetAttributeValues("memberOf"),
			UserAccountControl:   uac,
			EncryptionTypes:      int(encryption),
			encryptionTypesKnown: encryptionErr == nil && encryption > 0 && encryption <= 1<<31-1,
		})
	}
	return users, nil
}

func collectComputers(conn adLDAPSearcher, baseDN string) ([]ADComputer, error) {
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectCategory=computer)",
		[]string{
			"distinguishedName", "sAMAccountName", "userAccountControl",
			"operatingSystem", "operatingSystemVersion",
			"servicePrincipalName", "lastLogon",
			"msDS-AllowedToDelegateTo",
			"msDS-AllowedToActOnBehalfOfOtherIdentity",
		},
		nil,
	)
	result, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, err
	}

	var computers []ADComputer
	for _, entry := range result.Entries {
		uac, err := requiredADInteger(entry, "userAccountControl")
		if err != nil || uac < 0 || uac > 1<<32-1 {
			return nil, fmt.Errorf("required account control attribute unavailable")
		}
		spns := entry.GetAttributeValues("servicePrincipalName")
		isDC := uac&0x2000 != 0 // SERVER_TRUST_ACCOUNT
		computers = append(computers, ADComputer{
			DN:                     entry.DN,
			SAMAccountName:         entry.GetAttributeValue("sAMAccountName"),
			Enabled:                uac&0x02 == 0,
			OperatingSystem:        entry.GetAttributeValue("operatingSystem"),
			OperatingSystemVersion: entry.GetAttributeValue("operatingSystemVersion"),
			IsDomainController:     isDC,
			SPNs:                   spns,
			UnconstrainedDeleg:     uac&0x80000 != 0, // TRUSTED_FOR_DELEGATION
			ConstrainedDeleg:       entry.GetAttributeValues("msDS-AllowedToDelegateTo"),
			RBCD:                   entry.GetAttributeValues("msDS-AllowedToActOnBehalfOfOtherIdentity"),
			LastLogon:              atoi64(entry.GetAttributeValue("lastLogon")),
		})
	}
	return computers, nil
}

func collectGroups(conn adLDAPSearcher, baseDN string) ([]ADGroup, error) {
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectCategory=group)",
		[]string{"distinguishedName", "sAMAccountName", "member", "adminCount"},
		nil,
	)
	result, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, err
	}

	var groups []ADGroup
	for _, entry := range result.Entries {
		groups = append(groups, ADGroup{
			DN:             entry.DN,
			SAMAccountName: entry.GetAttributeValue("sAMAccountName"),
			Members:        entry.GetAttributeValues("member"),
			AdminCount:     entry.GetAttributeValue("adminCount") == "1",
		})
	}
	return groups, nil
}

func collectGPOs(conn adLDAPSearcher, baseDN string) ([]ADGPO, error) {
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=groupPolicyContainer)",
		[]string{"distinguishedName", "displayName", "gPCFileSysPath", "gPCMachineExtensionNames", "versionNumber"},
		nil,
	)
	result, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, err
	}

	var gpos []ADGPO
	for _, entry := range result.Entries {
		gpos = append(gpos, ADGPO{
			DN:             entry.DN,
			DisplayName:    entry.GetAttributeValue("displayName"),
			GpcFileSysPath: entry.GetAttributeValue("gPCFileSysPath"),
			Extensions:     entry.GetAttributeValue("gPCMachineExtensionNames"),
			VersionNumber:  atoi(entry.GetAttributeValue("versionNumber")),
		})
	}
	return gpos, nil
}

func collectCertTemplates(conn adLDAPSearcher, baseDN string) ([]ADCertTemplate, error) {
	configDN := "CN=Configuration," + baseDN
	req := ldap.NewSearchRequest(
		"CN=Certificate Templates,CN=Public Key Services,CN=Services,"+configDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=pKICertificateTemplate)",
		[]string{
			"distinguishedName", "displayName",
			"msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
			"nTSecurityDescriptor",
		},
		nil,
	)
	result, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, err
	}

	var templates []ADCertTemplate
	for _, entry := range result.Entries {
		nameFlag := atoi64(entry.GetAttributeValue("msPKI-Certificate-Name-Flag"))
		enrollFlag := atoi64(entry.GetAttributeValue("msPKI-Enrollment-Flag"))
		templates = append(templates, ADCertTemplate{
			DN:                      entry.DN,
			DisplayName:             entry.GetAttributeValue("displayName"),
			CertificateNameFlag:     nameFlag,
			EnrollmentFlag:          enrollFlag,
			SecurityDescriptor:      entry.GetAttributeValue("nTSecurityDescriptor"),
			SuppliedInRequest:       nameFlag&0x01 != 0,
			RequiresManagerApproval: enrollFlag&0x02 != 0,
		})
	}
	return templates, nil
}

func collectCAs(conn adLDAPSearcher, baseDN string) ([]ADCA, error) {
	configDN := "CN=Configuration," + baseDN
	req := ldap.NewSearchRequest(
		"CN=Enrollment Services,CN=Public Key Services,CN=Services,"+configDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=pKIEnrollmentService)",
		[]string{"distinguishedName", "displayName", "cACertificateDN", "flags"},
		nil,
	)
	result, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, err
	}

	var cas []ADCA
	for _, entry := range result.Entries {
		flags := atoi64(entry.GetAttributeValue("flags"))
		cas = append(cas, ADCA{
			DN:              entry.DN,
			DisplayName:     entry.GetAttributeValue("displayName"),
			CACertificateDN: entry.GetAttributeValue("cACertificateDN"),
			Flags:           flags,
			WebEnrollment:   false, // detected via separate HTTP probe, not LDAP
		})
	}
	return cas, nil
}

func collectDomainPolicy(conn adLDAPSearcher, baseDN string) (ADDomainPolicy, error) {
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		[]string{
			"minPwdLength", "pwdProperties", "lockoutThreshold",
			"lockoutDuration", "maxPwdAge", "minPwdAge", "pwdHistoryLength",
		},
		nil,
	)
	result, err := conn.Search(req)
	if err != nil {
		return ADDomainPolicy{}, err
	}
	if len(result.Entries) == 0 {
		return ADDomainPolicy{}, fmt.Errorf("no domain policy found at %s", baseDN)
	}

	entry := result.Entries[0]
	policyValues := map[string]int64{}
	for _, name := range []string{"minPwdLength", "pwdProperties", "lockoutThreshold", "pwdHistoryLength"} {
		value, err := requiredADInteger(entry, name)
		if err != nil || value < 0 || value > 1<<31-1 {
			return ADDomainPolicy{}, fmt.Errorf("required domain policy attribute unavailable")
		}
		policyValues[name] = value
	}
	pwdProps := int(policyValues["pwdProperties"])

	// Get krbtgt pwdLastSet; a failed/empty query remains unavailable.
	krbtgtReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false,
		"(&(objectClass=user)(sAMAccountName=krbtgt))",
		[]string{"pwdLastSet"},
		nil,
	)
	var krbtgtLastSet int64
	krbtgtResult, err := conn.Search(krbtgtReq)
	if err == nil && krbtgtResult != nil && len(krbtgtResult.Entries) == 1 {
		krbtgtLastSet, _ = requiredADInteger(krbtgtResult.Entries[0], "pwdLastSet")
	}

	return ADDomainPolicy{
		MinPasswordLength:    int(policyValues["minPwdLength"]),
		PasswordComplexity:   pwdProps&0x01 != 0,
		LockoutThreshold:     int(policyValues["lockoutThreshold"]),
		PasswordHistoryCount: int(policyValues["pwdHistoryLength"]),
		KrbtgtLastSet:        krbtgtLastSet,
		krbtgtKnown:          krbtgtLastSet > 116444736000000000 && krbtgtLastSet <= 116444736000000000+time.Now().UnixNano()/100,
	}, nil
}

// dnToFQDN converts "DC=corp,DC=local" to "corp.local".
func dnToFQDN(dn string) string {
	var parts []string
	for _, component := range strings.Split(dn, ",") {
		component = strings.TrimSpace(component)
		if strings.HasPrefix(strings.ToUpper(component), "DC=") {
			parts = append(parts, component[3:])
		}
	}
	return strings.Join(parts, ".")
}

func atoi(s string) int {
	if s == "" {
		return 0
	}
	v, _ := strconv.Atoi(s)
	return v
}

func atoi64(s string) int64 {
	if s == "" {
		return 0
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

// Missing/malformed numeric attributes cannot be normalized to known zero.
func requiredADInteger(entry *ldap.Entry, name string) (int64, error) {
	values := entry.GetAttributeValues(name)
	if len(values) != 1 || values[0] == "" {
		return 0, fmt.Errorf("required LDAP integer unavailable")
	}
	return strconv.ParseInt(values[0], 10, 64)
}
