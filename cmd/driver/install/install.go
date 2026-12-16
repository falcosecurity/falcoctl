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
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pterm/pterm"
	"github.com/spf13/cobra"
	"golang.org/x/net/context"

	driverdistro "github.com/falcosecurity/falcoctl/pkg/driver/distro"
	driverkernel "github.com/falcosecurity/falcoctl/pkg/driver/kernel"
	"github.com/falcosecurity/falcoctl/pkg/options"
	"github.com/falcosecurity/falcoctl/pkg/output"
)

type driverDownloadOptions struct {
	InsecureDownload bool
	HTTPTimeout      time.Duration
	HTTPHeaders      string
}

type driverInstallOptions struct {
	*options.Common
	*options.Driver
	Download        bool
	Compile         bool
	DownloadHeaders bool
	driverDownloadOptions
}

// NewDriverInstallCmd returns the driver install command.
func NewDriverInstallCmd(ctx context.Context, opt *options.Common, driver *options.Driver) *cobra.Command {
	o := driverInstallOptions{
		Common: opt,
		Driver: driver,
		// Defaults to downloading or building if needed
		Download: true,
		Compile:  true,
	}

	cmd := &cobra.Command{
		Use:                   "install [flags]",
		DisableFlagsInUseLine: true,
		Short:                 "Install previously configured driver",
		Long:                  `Install previously configured driver, either downloading it or attempting a build.`,
		RunE: func(_ *cobra.Command, _ []string) error {
			dest, err := o.RunDriverInstall(ctx)
			if dest != "" {
				// An explicitly selected kernel may not be the running kernel.
				// Its artifact can be installed, but cannot be loaded here.
				runningKernel, kernelErr := driverkernel.FetchInfo("", "")
				if kernelErr != nil {
					return errors.Join(err, kernelErr)
				}
				if o.Kr.String() != runningKernel.String() {
					o.Printer.Logger.Info("Skipping driver load for a different kernel.",
						o.Printer.Logger.Args("kernel release", o.Kr.String()))
					return err
				}
				// Fallback: try to load any available driver if leaving with an error.
				// It is only useful for kmod, as it will try to
				// modprobe a pre-existent version of the driver,
				// hoping it will be compatible.
				loadErr := driver.Type.Load(o.Printer, dest, o.Name, err != nil)
				if err == nil {
					return loadErr
				}
			}
			return err
		},
	}

	cmd.Flags().BoolVar(&o.Download, "download", true, "Whether to enable download of prebuilt drivers")
	cmd.Flags().BoolVar(&o.Compile, "compile", true, "Whether to enable local compilation of drivers")
	cmd.Flags().BoolVar(&o.DownloadHeaders, "download-headers", true, "Whether to enable automatic kernel headers download where supported")
	cmd.Flags().BoolVar(&o.InsecureDownload, "http-insecure", false, "Whether you want to allow insecure downloads or not")
	cmd.Flags().DurationVar(&o.HTTPTimeout, "http-timeout", 60*time.Second, "Timeout for each http try")
	cmd.Flags().StringVar(&o.HTTPHeaders, "http-headers",
		"",
		"Optional comma-separated list of headers for the http GET request "+
			"(e.g. --http-headers='x-emc-namespace: default,Proxy-Authenticate: Basic'). Not necessary if default repo is used")
	return cmd
}

//nolint:gosec // this was an existent option in falco-driver-loader that we are porting.
func setDefaultHTTPClientOpts(downloadOptions driverDownloadOptions) {
	// Skip insecure verify
	if downloadOptions.InsecureDownload {
		http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	http.DefaultClient.Timeout = downloadOptions.HTTPTimeout
}

// RunDriverInstall implements the driver install command.
func (o *driverInstallOptions) RunDriverInstall(ctx context.Context) (string, error) {
	o.Printer.Logger.Info("Running falcoctl driver install", o.Printer.Logger.Args(
		"driver version", o.Driver.Version,
		"driver type", o.Driver.Type,
		"driver name", o.Driver.Name,
		"compile", o.Compile,
		"download", o.Download,
		"target", o.Distro.String(),
		"arch", o.Kr.Architecture.ToNonDeb(),
		"kernel release", o.Kr.String(),
		"kernel version", o.Kr.KernelVersion))

	if !o.Driver.Type.HasArtifacts() {
		o.Printer.Logger.Info("No artifacts needed for the selected driver.")
		return "", nil
	}

	if !o.Download && !o.Compile {
		o.Printer.Logger.Info("Nothing to do: download and compile disabled.")
		return "", nil
	}

	// With --download=false (native installation) the module must persist in DKMS,
	// so an inconsistent DKMS installation is an error. Otherwise (e.g. driver-loader
	// containers) the built module is loaded directly and DKMS persistence is not required.
	// Capture the user's choice before download gets disabled for unsupported systems below.
	requireDKMSInstall := !o.Download

	if o.Distro.String() == driverdistro.UndeterminedDistro {
		if o.Compile {
			o.Download = false
			o.Printer.Logger.Info(
				"Detected an unsupported target system, please get in touch with the Falco community. Trying to compile anyway.")
		} else {
			return "", fmt.Errorf("detected an unsupported target system, please get in touch with the Falco community")
		}
	}

	var (
		dest string
		buf  bytes.Buffer
		err  error
	)

	if o.Download {
		setDefaultHTTPClientOpts(o.driverDownloadOptions)
		if !o.Printer.DisableStyling {
			o.Printer.Spinner, _ = o.Printer.Spinner.Start("Trying to download the driver")
		}
		dest, err = driverdistro.Download(ctx, o.Distro, o.Printer.WithWriter(&buf), o.Kr, o.Driver.Name,
			o.Driver.Type, o.Driver.Version, o.Driver.Repos, o.HTTPHeaders)
		if o.Printer.Spinner != nil {
			_ = o.Printer.Spinner.Stop()
		}
		if o.Printer.Logger.Formatter == pterm.LogFormatterJSON {
			// Only print formatted text if we are formatting to json
			out := strings.ReplaceAll(buf.String(), "\n", ";")
			o.Printer.Logger.Info("Driver download", o.Printer.Logger.Args("output", out))
		} else {
			// Print much more readable output as-is
			o.Printer.DefaultText.Print(buf.String())
		}
		buf.Reset()
		if err == nil {
			o.Printer.Logger.Info("Driver downloaded.", o.Printer.Logger.Args("path", dest))
			return dest, nil
		}
		if errors.Is(err, driverdistro.ErrAlreadyPresent) {
			o.Printer.Logger.Info("Skipping download, driver already present.", o.Printer.Logger.Args("path", dest))
			return dest, nil
		}
		// Print the error but go on
		// attempting a build if requested
		if o.Compile {
			o.Printer.Logger.Warn(err.Error())
		}
	}

	if o.Compile {
		if !o.Printer.DisableStyling {
			o.Printer.Spinner, _ = o.Printer.Spinner.Start("Trying to build the driver")
		}
		dest, err = driverdistro.Build(ctx, o.Distro, o.Printer.WithWriter(&buf), o.Kr, o.Name, o.Type, o.Version, o.DownloadHeaders)
		if o.Printer.Spinner != nil {
			_ = o.Printer.Spinner.Stop()
		}
		if o.Printer.Logger.Formatter == pterm.LogFormatterJSON {
			// Only print formatted text if we are formatting to json
			out := strings.ReplaceAll(buf.String(), "\n", ";")
			o.Printer.Logger.Info("Driver build", o.Printer.Logger.Args("output", out))
		} else {
			// Print much more readable output as-is
			o.Printer.DefaultText.Print(buf.String())
		}
		buf.Reset()
		// Logged here rather than in Build, whose logger writes to the build output above.
		err = tolerateDKMSInconsistency(o.Printer, err, requireDKMSInstall)
		if err == nil {
			return dest, nil
		}
	}

	return o.Driver.Name, fmt.Errorf("failed: %w", err)
}

// tolerateDKMSInconsistency downgrades an inconsistent DKMS installation to a warning, unless
// the module is required to persist in DKMS.
func tolerateDKMSInconsistency(printer *output.Printer, err error, requireDKMSInstall bool) error {
	if requireDKMSInstall || !errors.Is(err, driverdistro.ErrDKMSInconsistent) {
		return err
	}
	printer.Logger.Warn("DKMS reports that the installed module differs from the built one. "+
		"Using the built module; a later modprobe may load a different one.",
		printer.Logger.Args("err", err.Error()))
	return nil
}
