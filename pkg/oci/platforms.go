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

package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/falcosecurity/falcoctl/pkg/oci/repository"
)

// Platforms returns a list of all available platforms for a given ref.
func Platforms(ctx context.Context, ref string, client remote.Client) (map[string]struct{}, error) {
	repo, err := repository.NewRepository(ref, repository.WithClient(client))
	if err != nil {
		return nil, err
	}

	refDesc, refReader, err := repo.FetchReference(ctx, ref)
	if err != nil {
		return nil, err
	}
	// Only the descriptor is needed, but the body must be closed to release the connection.
	_ = refReader.Close()

	if refDesc.MediaType != v1.MediaTypeImageIndex {
		return nil, fmt.Errorf("reference does not point to an index")
	}

	indexReader, err := repo.Fetch(ctx, refDesc)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch descriptor: %w", err)
	}
	defer indexReader.Close()

	indexBytes, err := io.ReadAll(indexReader)
	if err != nil {
		return nil, err
	}

	var index v1.Index
	if err = json.Unmarshal(indexBytes, &index); err != nil {
		return nil, fmt.Errorf("unable to unmarshal index: %w", err)
	}

	return platformsFromIndex(&index), nil
}

// platformsFromIndex collects the set of "os-arch" platforms declared by the
// manifests of an image index. The platform field is optional in the OCI image
// index schema and Descriptor.Platform is a pointer, so an entry may legitimately
// omit it (an attestation or referrers entry, for example). Such entries are
// skipped instead of being dereferenced, matching the guard already used when
// resolving a manifest in the puller.
func platformsFromIndex(index *v1.Index) map[string]struct{} {
	platforms := make(map[string]struct{})
	for i := range index.Manifests {
		manifest := index.Manifests[i]
		if manifest.Platform == nil {
			continue
		}
		platform := manifest.Platform.OS + "-" + manifest.Platform.Architecture
		platforms[platform] = struct{}{}
	}

	return platforms
}
