// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023 The Falco Authors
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

package puller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/file"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/falcosecurity/falcoctl/pkg/oci"
	"github.com/falcosecurity/falcoctl/pkg/oci/repository"
	"github.com/falcosecurity/falcoctl/pkg/output"
)

// Puller implements pull operations.
type Puller struct {
	Client    remote.Client
	tracker   output.Tracker
	plainHTTP bool
}

// NewPuller create a new puller that can be used for pull operations.
// The client must be ready to be used by the puller.
func NewPuller(client remote.Client, plainHTTP bool, tracker output.Tracker) *Puller {
	return &Puller{
		Client:    client,
		tracker:   tracker,
		plainHTTP: plainHTTP,
	}
}

// Pull an artifact from a remote registry.
// Ref format follows: REGISTRY/REPO[:TAG|@DIGEST]. Ex. localhost:5000/hello:latest.
func (p *Puller) Pull(ctx context.Context, ref, destDir, os, arch string) (*oci.RegistryResult, error) {
	fileStore, err := file.New(destDir)
	if err != nil {
		return nil, err
	}

	repo, err := repository.NewRepository(ref,
		repository.WithClient(p.Client),
		repository.WithPlainHTTP(p.plainHTTP))
	if err != nil {
		return nil, err
	}

	// if no tag was specified, "latest" is used
	if repo.Reference.Reference == "" {
		ref += ":" + oci.DefaultTag
		repo.Reference.Reference = oci.DefaultTag
	}

	refDesc, refReader, err := repo.FetchReference(ctx, ref)
	if err != nil {
		return nil, err
	}
	// Only the descriptor is needed, but the body must be closed to release the connection.
	_ = refReader.Close()

	copyOpts := oras.CopyOptions{}
	copyOpts.Concurrency = 1
	if refDesc.MediaType == v1.MediaTypeImageIndex {
		plt := &v1.Platform{
			OS:           os,
			Architecture: arch,
		}
		copyOpts.WithTargetPlatform(plt)
	}

	localTarget := oras.Target(fileStore)

	if p.tracker != nil {
		localTarget = p.tracker(localTarget)
	}
	desc, err := oras.Copy(ctx, repo, ref, localTarget, ref, copyOpts)

	if err != nil {
		return nil, fmt.Errorf("unable to pull artifact %s with tag %s from repo %s: %w",
			repo.Reference.Repository, repo.Reference.Reference, repo.Reference.Repository, err)
	}

	manifest, err := manifestFromDesc(ctx, localTarget, &desc)
	if err != nil {
		return nil, err
	}

	var artifactType oci.ArtifactType
	switch manifest.Layers[0].MediaType {
	case oci.FalcoPluginLayerMediaType:
		artifactType = oci.Plugin
	case oci.FalcoRulesfileLayerMediaType:
		artifactType = oci.Rulesfile
	case oci.FalcoAssetLayerMediaType:
		artifactType = oci.Asset
	case oci.FalcoConfigLayerMediaType:
		artifactType = oci.Falcoconfig
	default:
		return nil, fmt.Errorf("unknown media type: %q", manifest.Layers[0].MediaType)
	}

	filename := manifest.Layers[0].Annotations[v1.AnnotationTitle]

	return &oci.RegistryResult{
		RootDigest: string(refDesc.Digest),
		Digest:     string(desc.Digest),
		Type:       artifactType,
		Filename:   filename,
	}, nil
}

// Descriptor retrieves the descriptor of an artifact from a remote repository.
func (p *Puller) Descriptor(ctx context.Context, ref string) (*v1.Descriptor, error) {
	repo, err := repository.NewRepository(ref, repository.WithClient(p.Client), repository.WithPlainHTTP(p.plainHTTP))
	if err != nil {
		return nil, err
	}

	desc, descReader, err := repo.FetchReference(ctx, ref)
	if err != nil {
		return nil, err
	}
	// Only the descriptor is needed. The body must still be closed, or the
	// connection behind it is never released: "artifact follow" calls this
	// for every ref on every check.
	_ = descReader.Close()
	return &desc, nil
}

func manifestFromDesc(ctx context.Context, target oras.Target, desc *v1.Descriptor) (*v1.Manifest, error) {
	var manifest v1.Manifest

	descReader, err := target.Fetch(ctx, *desc)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch descriptor with digest %q: %w", desc.Digest, err)
	}
	defer descReader.Close()

	descBytes, err := io.ReadAll(descReader)
	if err != nil {
		return nil, fmt.Errorf("unable to read bytes from descriptor: %w", err)
	}

	if err = json.Unmarshal(descBytes, &manifest); err != nil {
		return nil, fmt.Errorf("unable to unmarshal manifest: %w", err)
	}

	if len(manifest.Layers) < 1 {
		return nil, fmt.Errorf("no layers in manifest")
	}

	return &manifest, nil
}

// manifest retieves the manifest of an artifact, also taking care of resolving to it walking through indexes.
// If the artifact has a v1.MediaTypeImageIndex descriptor then it fetches the manifest for the
// specified platform.
func (p *Puller) manifest(ctx context.Context, ref, os, arch string) (*v1.Manifest, error) {
	var manifest v1.Manifest

	manifestBytes, err := p.RawManifest(ctx, ref, os, arch)
	if err != nil {
		return nil, fmt.Errorf("unable to get manifest: %w", err)
	}

	if err = json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("unable to unmarshal manifest: %w", err)
	}

	return &manifest, nil
}

// RawManifest fetches the manifest layer from a given reference.
// If the artifact has a v1.MediaTypeImageIndex descriptor then it fetches the manifest for the
// specified platform.
func (p *Puller) RawManifest(ctx context.Context, ref, os, arch string) ([]byte, error) {
	repo, err := repository.NewRepository(ref, repository.WithClient(p.Client), repository.WithPlainHTTP(p.plainHTTP))
	if err != nil {
		return nil, err
	}

	desc, manifestReader, err := repo.FetchReference(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch reference %q: %w", ref, err)
	}
	defer manifestReader.Close()

	// Resolve to actual manifest if an index is found.
	if desc.MediaType == v1.MediaTypeImageIndex {
		var index v1.Index
		indexReader := manifestReader
		defer indexReader.Close()

		indexBytes, err := io.ReadAll(indexReader)
		if err != nil {
			return nil, fmt.Errorf("unable to read manifest: %w", err)
		}
		if err = json.Unmarshal(indexBytes, &index); err != nil {
			return nil, fmt.Errorf("unable to unmarshal manifest: %w", err)
		}

		found := false
		for _, manifest := range index.Manifests {
			// platform is optional in the image index spec, so an entry may
			// legitimately omit it (an attestation or referrers entry, say).
			if manifest.Platform == nil {
				continue
			}
			if manifest.Platform.OS == os &&
				manifest.Platform.Architecture == arch {
				desc = manifest
				found = true
				break
			}
		}

		if !found {
			return nil, fmt.Errorf("unable to find a manifest matching the given platform: %s/%s", os, arch)
		}

		manifestReader, err = repo.Fetch(ctx, desc)
		if err != nil {
			return nil, fmt.Errorf("unable to fetch manifest desc with digest %s: %w", desc.Digest.String(), err)
		}
		// The deferred Close calls above hold the index reader, not this one.
		defer manifestReader.Close()
	}

	manifestBytes, err := io.ReadAll(manifestReader)
	if err != nil {
		return nil, fmt.Errorf("unable to read bytes from manifest reader for ref %q: %w", ref, err)
	}

	return manifestBytes, nil
}

// ArtifactConfig fetches only the config layer from a given ref.
// If the artifact has a v1.MediaTypeImageIndex descriptor then it fetches the config layer for the
// specified platform.
func (p *Puller) ArtifactConfig(ctx context.Context, ref, os, arch string) (*oci.ArtifactConfig, error) {
	configBytes, err := p.RawConfigLayer(ctx, ref, os, arch)
	if err != nil {
		return nil, err
	}

	var artifactConfig oci.ArtifactConfig
	if err = json.Unmarshal(configBytes, &artifactConfig); err != nil {
		return nil, err
	}

	return &artifactConfig, nil
}

// RawConfigLayer fetches only the config layer from a given ref.
// If the artifact has a v1.MediaTypeImageIndex descriptor then it fetches the config layer for the
// specified platform.
func (p *Puller) RawConfigLayer(ctx context.Context, ref, os, arch string) ([]byte, error) {
	repo, err := repository.NewRepository(ref, repository.WithClient(p.Client), repository.WithPlainHTTP(p.plainHTTP))
	if err != nil {
		return nil, err
	}

	manifest, err := p.manifest(ctx, ref, os, arch)
	if err != nil {
		return nil, err
	}

	configRef := manifest.Config.Digest.String()

	descriptor, err := repo.Blobs().Resolve(ctx, configRef)
	if err != nil {
		return nil, err
	}

	rc, err := repo.Fetch(ctx, descriptor)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	configBytes, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}

	return configBytes, nil
}

// CheckAllowedType does a preliminary check on the manifest to state whether we are allowed
// or not to download this type of artifact. If allowedTypes is empty, everything is allowed,
// else it is used to perform the check.
func (p *Puller) CheckAllowedType(ctx context.Context, ref, os, arch string, allowedTypes []oci.ArtifactType) error {
	if len(allowedTypes) == 0 {
		return nil
	}

	manifest, err := p.manifest(ctx, ref, os, arch)
	if err != nil {
		return err
	}

	if len(manifest.Layers) == 0 {
		return fmt.Errorf("malformed artifact, expected to find at least one layer for ref %q", ref)
	}

	for _, t := range allowedTypes {
		if manifest.Layers[0].MediaType == t.ToMediaType() {
			return nil
		}
	}

	return fmt.Errorf("cannot download artifact of type %q: type not permitted", oci.HumanReadableMediaType(manifest.Layers[0].MediaType))
}
