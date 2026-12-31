package firecracker

import "github.com/cwj2001/cellglen/internal/qos"

// Keep the existing jail configuration API and JSON representation.
type TokenBucketLimit = qos.TokenBucketLimit
type DriveRateLimit = qos.TokenBucketLimit
type NetworkRateLimitConfig = qos.NetworkRateLimitConfig
