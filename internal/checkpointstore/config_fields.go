package checkpointstore

import (
	"net"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/minio/minio-go/v7/pkg/s3utils"
)

func checkpointConfigField(config *Config, key string) any {
	switch key {
	case "Endpoint", "endpoint":
		return &config.Endpoint
	case "Bucket", "bucket":
		return &config.Bucket
	case "Region", "region":
		return &config.Region
	case "Prefix", "prefix":
		return &config.Prefix
	case "CredentialsFile", "credentialsFile":
		return &config.CredentialsFile
	case "authMode":
		return &config.AuthMode
	case "roleArn":
		return &config.RoleARN
	case "webIdentityTokenFile":
		return &config.WebIdentityTokenFile
	case "CAFile", "caFile":
		return &config.CAFile
	case "Addresses", "addresses":
		return &config.Addresses
	case "MaxArchiveBytes", "maxArchiveBytes":
		return &config.MaxArchiveBytes
	case "PreallocateMaterializedArchive", "preallocateMaterializedArchive":
		return &config.PreallocateMaterializedArchive
	case "allowInsecureHttp":
		return &config.AllowInsecureHTTP
	case "parallelZstdWorkers":
		return &config.ParallelZstdWorkers
	default:
		return nil
	}
}

// ValidateConfigFields checks only declared host-store fields; it does not read
// credentials, system trust, a CA file, or contact the object backend.
func ValidateConfigFields(config Config) error {
	_, err := configFieldsEndpoint(config)
	return err
}

const maxObjectBytes = 5 << 40

func configFieldsEndpoint(config Config) (*url.URL, error) {
	u, valid := endpointURL(config.Endpoint, config.AllowInsecureHTTP)
	if !valid || s3utils.CheckValidBucketNameStrict(config.Bucket) != nil || config.Region == "" || config.MaxArchiveBytes < 1 || config.MaxArchiveBytes > maxObjectBytes {
		return nil, ErrInvalid
	}
	if u.Scheme == "http" && config.CAFile != "" {
		return nil, ErrInvalid
	}
	if _, err := resolveArchiveZstdWorkers(config.ParallelZstdWorkers); err != nil {
		return nil, err
	}
	if err := validateS3Auth(config); err != nil {
		return nil, err
	}
	for _, path := range [...]string{config.CredentialsFile, config.CAFile, config.WebIdentityTokenFile} {
		if path != "" && !absoluteS3File(path) {
			return nil, ErrPrivatePath
		}
	}
	if config.Prefix != "" {
		for _, part := range strings.Split(config.Prefix, "/") {
			if !checkpointID.MatchString(part) {
				return nil, ErrInvalid
			}
		}
	}
	for _, address := range config.Addresses {
		if net.ParseIP(address) == nil {
			return nil, ErrInvalid
		}
	}
	return u, nil
}

func absoluteS3File(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsRune(path, 0)
}
