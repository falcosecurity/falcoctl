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

package driverinstall

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/pterm/pterm"
	"github.com/stretchr/testify/require"

	driverdistro "github.com/falcosecurity/falcoctl/pkg/driver/distro"
	"github.com/falcosecurity/falcoctl/pkg/output"
)

func TestTolerateDKMSInconsistency(t *testing.T) {
	const warning = "installed module differs from the built one"
	inconsistent := fmt.Errorf("driver falco: %w: (Differences between built and installed modules)",
		driverdistro.ErrDKMSInconsistent)
	other := errors.New("driver falco is not installed in DKMS")
	for _, tc := range []struct {
		name     string
		err      error
		require  bool
		wantErr  error
		wantWarn bool
	}{
		{name: "inconsistent tolerated", err: inconsistent, wantWarn: true},
		{name: "inconsistent required", err: inconsistent, require: true, wantErr: inconsistent},
		{name: "other error tolerated", err: other, wantErr: other},
		{name: "other error required", err: other, require: true, wantErr: other},
		{name: "no error", err: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			// JSON at warning level: the warning must not depend on info-level build output.
			printer := output.NewPrinter(pterm.LogLevelWarn, pterm.LogFormatterJSON, &logs)
			err := tolerateDKMSInconsistency(printer, tc.err, tc.require)
			require.Equal(t, tc.wantErr, err)
			if tc.wantWarn {
				require.Contains(t, logs.String(), `"level":"WARN"`)
				require.Contains(t, logs.String(), warning)
				return
			}
			require.NotContains(t, logs.String(), warning)
		})
	}
}
