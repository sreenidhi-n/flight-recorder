package mitigation_test

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/tass-security/tass/internal/contract"
	"github.com/tass-security/tass/internal/mitigation"
	"github.com/tass-security/tass/pkg/contracts"
)

var updateGolden = flag.Bool("update", false, "regenerate golden files from current GenerateMitigation output")

// goldenViolations are the fixed canonical inputs for the violation-path golden pin.
// Never change these inputs — change only requires regenerating the golden files
// with -update (which means the violation path's output changed and must be justified).
var goldenViolations = []struct {
	name string
	v    contract.Violation
}{
	{
		name: "network_access",
		v: makeViolation(contracts.CatNetworkAccess, contract.RuleForbidden,
			"HTTP client outbound request", "ast:go:net/http:Client.Do",
			"internal/client/api.go", 42,
			`category "network_access" is forbidden by contract`),
	},
	{
		name: "external_api",
		v: makeViolation(contracts.CatExternalAPI, contract.RuleForbidden,
			"boto3.client(s3)", "ast:py:boto3:client",
			"scripts/upload.py", 18,
			`category "external_api" is forbidden by contract`),
	},
	{
		name: "database_op",
		v: makeViolation(contracts.CatDatabaseOp, contract.RuleForbidden,
			"db.Exec (DELETE)", "ast:go:database/sql:DB.Exec",
			"repo/users.go", 55,
			`category "database_operation" is forbidden`),
	},
	{
		name: "filesystem",
		v: makeViolation(contracts.CatFileSystem, contract.RuleForbidden,
			"os.WriteFile", "ast:go:os:file:WriteFile",
			"util/export.go", 33,
			`category "filesystem_operation" is forbidden`),
	},
	{
		name: "privilege",
		v: makeViolation(contracts.CatPrivilege, contract.RuleForbidden,
			"exec.Command", "ast:go:os/exec:Command",
			"cmd/runner.go", 77,
			`category "privilege_pattern" is forbidden`),
	},
	{
		name: "external_dep",
		v: makeViolation(contracts.CatExternalDep, contract.RuleForbidden,
			"github.com/stripe/stripe-go/v76", "dep:go:github.com/stripe/stripe-go/v76",
			"go.mod", 14,
			`category "external_dependency" is forbidden`),
	},
}

// TestGenerateMitigations_ViolationGolden pins the byte-identical output of the
// violation path (GenerateMitigation). Run with -update to regenerate golden files
// from the current implementation before any refactor (BBB-1).
func TestGenerateMitigations_ViolationGolden(t *testing.T) {
	for _, tc := range goldenViolations {
		t.Run(tc.name, func(t *testing.T) {
			got := mitigation.GenerateMitigation(tc.v)
			golden := filepath.Join("testdata", "golden", tc.name+".txt")

			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(golden), 0755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(golden, []byte(got), 0644); err != nil {
					t.Fatalf("write golden %s: %v", golden, err)
				}
				return
			}

			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("read golden %s (run `go test -run TestGenerateMitigations_ViolationGolden -update` to generate): %v", golden, err)
			}
			if got != string(want) {
				t.Errorf("GenerateMitigation(%s) differs from golden\ngot:\n%s\nwant:\n%s", tc.name, got, string(want))
			}
		})
	}
}
