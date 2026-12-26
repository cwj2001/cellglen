package templatebuild

import (
	"context"
	"errors"
	"fmt"

	"github.com/cwj2001/cellglen/internal/oci"
)

// ErrImageNotFound means the registry could not supply the image, not that
// the controller lacks a local publication for it.
var ErrImageNotFound = errors.New("image not found in registry")

// ClientOCIResolver borrows its client's connection pool and registry policy.
type ClientOCIResolver struct{ client *oci.Client }

func NewClientOCIResolver(client *oci.Client) *ClientOCIResolver {
	return &ClientOCIResolver{client: client}
}

func (r *ClientOCIResolver) ResolveManifestDigest(ctx context.Context, image, arch string) (string, string, error) {
	if arch != "amd64" {
		return "", "", fmt.Errorf("%w: OCI registry resolution currently supports linux/amd64 only", ErrInvalidSpec)
	}
	img, err := r.client.Resolve(ctx, image)
	switch {
	case errors.Is(err, oci.ErrInvalidReference), errors.Is(err, oci.ErrUnsupportedPlatform), errors.Is(err, oci.ErrDestinationNotPermitted):
		return "", "", fmt.Errorf("%w: invalid OCI image, platform or registry destination", ErrInvalidSpec)
	case errors.Is(err, oci.ErrNotFound):
		return "", "", fmt.Errorf("%w: manifest or blob unavailable", ErrImageNotFound)
	case err != nil || !ociDigest.MatchString(img.Reference.Digest):
		// Authentication, network and upstream errors are transient. Never
		// expose a registry URL, challenge or response body to API clients.
		return "", "", errors.New("OCI registry resolution unavailable")
	}
	return img.Reference.String(), img.Reference.Digest, nil
}
