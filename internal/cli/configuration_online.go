package cli

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
)

func publishControllerConfig(ctx context.Context, cfg server.Config, controllerURL string, expectedRevision uint64) (store.ConfigurationPublication, error) {
	var receipt store.ConfigurationPublication
	if !controlstreams.ValidOrigin(controllerURL) {
		return receipt, errors.New("--controller-url must be a fixed HTTPS origin")
	}
	u, err := url.Parse(controllerURL)
	if err != nil || u.RawPath != "" || strings.HasSuffix(u.Host, ":") {
		return receipt, errors.New("--controller-url must be a fixed HTTPS origin")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return receipt, errors.New("--controller-url must use a valid HTTPS port")
		}
	}
	cfg, err = server.NormalizeConfigFields(cfg)
	if err != nil {
		return receipt, err
	}
	if cfg.TLS == nil {
		return receipt, errors.New("online publication requires controller mTLS credentials")
	}
	if err := cfg.BindControllerTLS(); err != nil {
		return receipt, err
	}
	payload, err := server.NewOnlineConfigurationRequest(cfg, expectedRevision)
	if err != nil {
		return receipt, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return receipt, err
	}
	roles := controlstreams.IdentityTopologySnapshot{
		ControllerIdentities:  controlstreams.Controllers(cfg.ControllerIdentity, cfg.ControllerIdentities),
		DataGatewayIdentities: cfg.DataGatewayIdentities, MetricsIdentity: cfg.MetricsIdentity, RevokedSerials: cfg.RevokedSerials,
	}
	transport, err := nodeagent.ControllerTransport(*cfg.TLS, cfg.ControllerIdentity, func(cert *x509.Certificate) bool {
		return roles.ControllerMatches(cert)
	})
	if err != nil {
		return receipt, err
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	u.Path = "/internal/admin/publish-config"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return receipt, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return receipt, fmt.Errorf("online publication did not return a receipt: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		switch response.StatusCode {
		case http.StatusConflict:
			return receipt, errors.New("online publication conflict: check revision, node custody, and unchanged topology; immutable changes require stopped publication")
		case http.StatusForbidden:
			return receipt, errors.New("online publication requires an authorized controller certificate")
		default:
			return receipt, fmt.Errorf("online publication rejected (HTTP %d)", response.StatusCode)
		}
	}
	limited := &io.LimitedReader{R: response.Body, N: (2 << 20) + 1}
	dec := json.NewDecoder(limited)
	if dec.Decode(&receipt) != nil || dec.Decode(new(any)) != io.EOF || limited.N == 0 || receipt.ID == "" ||
		receipt.Revision <= expectedRevision || receipt.PreviousRevision != expectedRevision ||
		receipt.Configuration.ClusterID != cfg.ClusterID {
		return store.ConfigurationPublication{}, errors.New("invalid online publication receipt")
	}
	return receipt, nil
}
