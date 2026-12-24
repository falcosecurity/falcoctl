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

package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"

	"github.com/falcosecurity/falcoctl/internal/config"
	"github.com/falcosecurity/falcoctl/pkg/options"
)

// The install command must take each directory from its own section of the config file.
func TestInstallDirectoriesFromConfig(t *testing.T) {
	const (
		envAssetsDir  = "/env/assets"
		flagAssetsDir = "/flag/assets"
	)

	viper.Reset()
	t.Cleanup(viper.Reset)

	configFile := filepath.Join(t.TempDir(), "falcoctl.yaml")
	content := `artifact:
  follow:
    rulesfilesDir: /follow/rules
    pluginsDir: /follow/plugins
    assetsDir: /follow/assets
    stateDir: /follow/state
  install:
    rulesfilesDir: /install/rules
    pluginsDir: /install/plugins
    assetsDir: /install/assets
    stateDir: /install/state
`
	if err := os.WriteFile(configFile, []byte(content), 0o600); err != nil {
		t.Fatalf("unable to write config file: %v", err)
	}
	if err := config.Load(configFile); err != nil {
		t.Fatalf("unable to load config file: %v", err)
	}

	tests := []struct {
		name string
		args []string
		env  string
		want map[string]string
	}{
		{
			name: "config file",
			want: map[string]string{
				options.FlagRulesFilesDir:   "/install/rules",
				options.FlagPluginsFilesDir: "/install/plugins",
				options.FlagAssetsFilesDir:  "/install/assets",
				options.FlagStateDir:        "/install/state",
			},
		},
		{
			name: "environment variable wins over the config file",
			env:  envAssetsDir,
			want: map[string]string{options.FlagAssetsFilesDir: envAssetsDir},
		},
		{
			name: "flag wins over the environment variable",
			args: []string{"--" + options.FlagAssetsFilesDir, flagAssetsDir},
			env:  envAssetsDir,
			want: map[string]string{options.FlagAssetsFilesDir: flagAssetsDir},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.env != "" {
				t.Setenv("FALCOCTL_ARTIFACT_INSTALL_ASSETSDIR", tt.env)
			}

			cmd := NewArtifactInstallCmd(t.Context(), options.NewOptions())
			if err := cmd.ParseFlags(tt.args); err != nil {
				t.Fatalf("unable to parse flags: %v", err)
			}
			if err := cmd.PreRunE(cmd, nil); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			for flag, want := range tt.want {
				if got := cmd.Flags().Lookup(flag).Value.String(); got != want {
					t.Errorf("--%s: got %q, want %q", flag, got, want)
				}
			}
		})
	}
}
