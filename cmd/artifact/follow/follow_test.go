// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2027 The Falco Authors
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

package follow

import (
	"context"
	"strings"
	"testing"

	"github.com/falcosecurity/falcoctl/pkg/options"
)

func TestArtifactFollowRejectsNonPositiveEvery(t *testing.T) {
	for _, every := range []string{"0s", "-1s"} {
		t.Run(every, func(t *testing.T) {
			cmd := NewArtifactFollowCmd(context.Background(), &options.Common{})
			if err := cmd.Flags().Set("every", every); err != nil {
				t.Fatalf("setting every flag: %v", err)
			}

			err := cmd.PreRunE(cmd, []string{"k8saudit-rules"})
			if err == nil {
				t.Fatal("expected an error for a non-positive every interval")
			}
			if !strings.Contains(err.Error(), "invalid value for --every") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
