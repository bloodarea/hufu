// Tests the serve command's argument validation and report shape. The command
// itself needs a bound server, so these tests cover the parts that decide whether
// an operator can start it at all and what the report exposes.
package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func TestServeRejectsUnknownDriver(t *testing.T) {
	command := newServeCommand(&clientConfig{})
	command.SetArgs([]string{"--provider", "p1", "--driver", "ivy"})
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "drivers only") {
		t.Fatalf("unknown driver error = %v", err)
	}
}

// Every driver the runtime implements must be exposable, otherwise a supported
// registry cannot be served or tested at all.
func TestServeAdmitsEveryImplementedDriver(t *testing.T) {
	for _, driver := range []string{"npm", "pypi", "cargo", "oci", "maven", "nuget", "gems", "composer", "hex"} {
		if !validServeDriver(driver) {
			t.Fatalf("driver %q is not exposable", driver)
		}
	}
	if validServeDriver("ivy") {
		t.Fatalf("an unimplemented driver was admitted")
	}
}

func TestServeRequiresProvider(t *testing.T) {
	command := newServeCommand(&clientConfig{})
	command.SetArgs([]string{"--driver", "oci"})
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "requires --provider") {
		t.Fatalf("missing provider error = %v", err)
	}
}

func TestServeRequiresScopeForNPM(t *testing.T) {
	command := newServeCommand(&clientConfig{})
	command.SetArgs([]string{"--provider", "p1", "--driver", "npm"})
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "requires --scope") {
		t.Fatalf("missing scope error = %v", err)
	}
}

// A write verb must stay opt-in, matching what exec does locally; the server
// authorizes independently and this never grants anything on its own.
func TestServeAllowsReadsOnlyByDefault(t *testing.T) {
	options := serveOptions{}
	cases := []struct {
		driver string
		read   resource.Action
		write  resource.Action
	}{
		{"npm", resource.NPMInstall, resource.NPMPublish},
		{"pypi", resource.PyPIFetch, resource.PyPIPublish},
		{"cargo", resource.CargoFetch, resource.CargoPublish},
		{"oci", resource.OCIPull, resource.OCIPush},
	}
	for _, tc := range cases {
		if !serveAllows(tc.driver, tc.read, options) {
			t.Fatalf("%s: read action was refused by default", tc.driver)
		}
		if serveAllows(tc.driver, tc.write, options) {
			t.Fatalf("%s: write action was allowed without --allow-publish", tc.driver)
		}
	}
	options.publish = true
	if !serveAllows("oci", resource.OCIPush, options) {
		t.Fatalf("oci push stayed refused after --allow-publish")
	}
}

// The address a serve report advertises must stay loopback: binding wider would
// expose the capability beyond this machine.
func TestServeAddressMustBeLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8080", "127.0.0.1:0"} {
		if !validServeAddress(address) {
			t.Fatalf("loopback address %q was refused", address)
		}
	}
	for _, address := range []string{"0.0.0.0:8080", ":8080", "192.168.1.5:8080", "localhost:8080", "127.0.0.1"} {
		if validServeAddress(address) {
			t.Fatalf("address %q was accepted but must be refused", address)
		}
	}
}
