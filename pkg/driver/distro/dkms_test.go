// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Falco Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package driverdistro

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/falcosecurity/driverkit/pkg/kernelrelease"
	"github.com/pterm/pterm"
	"github.com/stretchr/testify/require"

	"github.com/falcosecurity/falcoctl/pkg/output"
)

// fakeDKMS puts a dkms script in PATH that prints status for the test driver.
func fakeDKMS(t *testing.T, status string, fail bool) kernelrelease.KernelRelease {
	t.Helper()
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FALCOCTL_TEST_DKMS_STATUS", status)
	script := `#!/bin/sh
[ "$*" = 'status -m falco -v 11.0.0+driver -k 6.1.0 -a x86_64' ] || exit 2
printf '%s' "$FALCOCTL_TEST_DKMS_STATUS"
`
	if fail {
		script += "exit 1\n"
	}
	require.NoError(t, os.WriteFile(filepath.Join(bin, "dkms"), []byte(script), 0o755))
	kr := kernelrelease.FromString("6.1.0")
	kr.Architecture = kernelrelease.ArchitectureAmd64
	return kr
}

func TestCheckDKMSInstallation(t *testing.T) {
	const (
		inconsistent = "falco/11.0.0+driver, 6.1.0, x86_64: installed (WARNING! Diff between built and installed module!)\n"
		built        = "falco/11.0.0+driver, 6.1.0, x86_64: built\n"
	)
	for _, tc := range []struct {
		name    string
		status  string
		require bool
		wantOK  bool
	}{
		{name: "inconsistent tolerated", status: inconsistent, wantOK: true},
		{name: "inconsistent required", status: inconsistent, require: true},
		{name: "only built tolerated is still an error", status: built},
		{name: "only built required", status: built, require: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kr := fakeDKMS(t, tc.status, false)
			var logs bytes.Buffer
			printer := output.NewPrinter(pterm.LogLevelInfo, pterm.LogFormatterJSON, &logs)
			err := checkDKMSInstallation(context.Background(), printer, "falco", "11.0.0+driver", kr, tc.require)
			if tc.wantOK {
				require.NoError(t, err)
				require.Contains(t, logs.String(), "installed module differs from the built one")
				return
			}
			require.Error(t, err)
		})
	}
}

func TestVerifyDKMSInstallation(t *testing.T) {
	const (
		installed    = "falco/11.0.0+driver, 6.1.0, x86_64: installed\n"
		inconsistent = "falco/11.0.0+driver, 6.1.0, x86_64: installed (WARNING! Diff between built and installed module!)\n"
	)
	for _, tc := range []struct {
		name             string
		status           string
		fail             bool
		wantOK           bool
		wantInconsistent bool
	}{
		{name: "installed", status: installed, wantOK: true},
		{name: "only built", status: "falco/11.0.0+driver, 6.1.0, x86_64: built\n"},
		{name: "missing"},
		{name: "inconsistent", status: inconsistent, wantInconsistent: true},
		{name: "inconsistent then installed", status: inconsistent + installed, wantOK: true},
		{name: "installed lookalike", status: "falco/11.0.0+driver, 6.1.0, x86_64: installed-weak\n"},
		{name: "status command failed", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kr := fakeDKMS(t, tc.status, tc.fail)
			err := verifyDKMSInstallation(context.Background(), "falco", "11.0.0+driver", kr)
			if tc.wantOK {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Equal(t, tc.wantInconsistent, errors.Is(err, ErrDKMSInconsistent))
		})
	}
}
