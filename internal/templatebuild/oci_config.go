package templatebuild

import (
	"errors"
	"math"
	"net/netip"
	"strings"

	"github.com/cwj2001/cellglen/internal/oci"
)

// OCIRegistryConfig declares the operator's registry trust and extraction limits.
type OCIRegistryConfig struct {
	CAFile               string   `json:"caFile,omitempty"`
	CAHosts              []string `json:"caHosts,omitempty"`
	AllowPrivateNetworks bool     `json:"allowPrivateNetworks,omitempty"`
	AllowedCIDRs         []string `json:"allowedCIDRs,omitempty"`
	CredentialsFile      string   `json:"credentialsFile,omitempty"`
	MaxLayerBytes        int64    `json:"maxLayerBytes,omitempty"`
	MaxTotalBytes        int64    `json:"maxTotalBytes,omitempty"`
	MaxFiles             int      `json:"maxFiles,omitempty"`
}

// Validate checks declared config without opening CA or credentials files.
func (c *OCIRegistryConfig) Validate() error { return c.validate(nil) }

// ToOCIOptions converts registry config without opening files. A nil config
// selects the OCI client's defaults.
func (c *OCIRegistryConfig) ToOCIOptions() (oci.Options, error) {
	if c == nil {
		return oci.Options{}, nil
	}
	var networks []netip.Prefix
	if len(c.AllowedCIDRs) != 0 {
		networks = make([]netip.Prefix, len(c.AllowedCIDRs))
	}
	if err := c.validate(networks); err != nil {
		return oci.Options{}, err
	}
	return oci.Options{
		CAFile: c.CAFile, CAHosts: c.CAHosts, CredentialsFile: c.CredentialsFile,
		AllowPrivateNetworks: c.AllowPrivateNetworks, AllowedCIDRs: networks,
		Limits: oci.Limits{MaxLayerBytes: c.MaxLayerBytes, MaxTotalBytes: c.MaxTotalBytes, MaxFiles: c.MaxFiles},
	}, nil
}

func (c *OCIRegistryConfig) validate(networks []netip.Prefix) error {
	if c == nil {
		return nil
	}
	if c.CAFile != "" && !canonicalPath(c.CAFile) {
		return errors.New("OCI caFile must be an absolute canonical non-root path")
	}
	if c.CredentialsFile != "" && !canonicalPath(c.CredentialsFile) {
		return errors.New("OCI credentialsFile must be an absolute canonical non-root path")
	}
	if len(c.CAHosts) > 0 && c.CAFile == "" {
		return errors.New("OCI caHosts requires caFile")
	}
	for _, host := range c.CAHosts {
		if host == "" || strings.TrimSpace(host) != host {
			return errors.New("OCI caHosts entries must be non-empty authorities without surrounding whitespace")
		}
	}
	for i, raw := range c.AllowedCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return errors.New("OCI allowedCIDRs entries must be canonical masked network prefixes")
		}
		if networks != nil {
			networks[i] = p
		}
	}
	if c.MaxLayerBytes < 0 || c.MaxLayerBytes == math.MaxInt64 ||
		c.MaxTotalBytes < 0 || c.MaxTotalBytes == math.MaxInt64 ||
		c.MaxFiles < 0 || int64(c.MaxFiles) == math.MaxInt64 {
		return errors.New("invalid OCI extraction limits")
	}
	return nil
}
