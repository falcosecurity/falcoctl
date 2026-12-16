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
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/falcosecurity/driverkit/pkg/kernelrelease"
	"github.com/stretchr/testify/require"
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

func TestVerifyDKMSInstallation(t *testing.T) {
	const (
		prefix       = "falco/11.0.0+driver, 6.1.0, x86_64: "
		installed    = prefix + "installed\n"
		diff         = "(WARNING! Diff between built and installed module!)"
		missing      = "(WARNING! Missing some built modules!)"
		inconsistent = prefix + "installed " + diff + "\n"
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
		{name: "inconsistent dkms 3", status: prefix + "installed (Differences between built and installed modules)\n", wantInconsistent: true},
		{name: "inconsistent with original module", status: prefix + "installed (original_module exists) " + diff + "\n", wantInconsistent: true},
		{name: "missing modules", status: prefix + "installed " + missing + "\n"},
		{name: "missing modules dkms 3", status: prefix + "installed (Built modules are missing in the kernel modules folder)\n"},
		{name: "missing and inconsistent", status: prefix + "installed " + missing + " " + diff + "\n"},
		{name: "unknown note", status: prefix + "installed (original_module exists)\n"},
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
