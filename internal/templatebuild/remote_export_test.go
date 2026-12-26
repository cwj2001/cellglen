package templatebuild

import "crypto/tls"

// Tests use the real mTLS daemon and PostgreSQL store, but replace the local
// VM backend so the integration suite does not need KVM or a privileged jail.
var NewTestBuilderServer = newBuilderServer

func BuilderServerTestTLS(b *BuilderServer) *tls.Config { return b.tls.Clone() }

func BuilderClientTestTLS(c RemoteBuilderTLSConfig) (*tls.Config, error) { return c.tlsConfig(false) }
