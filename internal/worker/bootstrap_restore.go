package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/cwj2001/cellglen/internal/core"
)

const restoreBootstrapHeader = "X-Envd-Restore-Bootstrap"

type restoreBrokerCA struct {
	Clear   bool              `json:"clear,omitempty"`
	CAPem   string            `json:"caPem,omitempty"`
	EnvVars map[string]string `json:"envVars,omitempty"`
}

type restoreBootstrapPayload struct {
	GuestNetwork      *guestNetworkPayload `json:"guestNetwork,omitempty"`
	RotateAccessToken string               `json:"rotateAccessToken,omitempty"`
	RuntimeSync       guestRuntimeSync     `json:"runtimeSync"`
	RolloutExports    string               `json:"rolloutExports,omitempty"`
	BrokerCA          *restoreBrokerCA     `json:"brokerCA,omitempty"`
	Unfreeze          bool                 `json:"unfreeze"`
}

type restoreBootstrapOptions struct {
	fork, rewind  bool
	inlineNetwork bool
	// A non-nil pointer requests inline thaw. Take custody at dispatch,
	// not while preparing a request that might never reach the guest.
	retainOnThaw *bool
}

func (f *Firecracker) clearRestoredBroker(snap *core.Snapshot, opts restoreBootstrapOptions) bool {
	return (opts.fork || opts.rewind) && (f.broker != nil || snap.Egress.HasBroker())
}

// The caller uses the startup health capability to select this path. Never
// retry an uncertain mutation: losing the response can mean a running VM with
// a new token. Only an absent endpoint or missing capability selects legacy.
func (f *Firecracker) bootstrapRestoredGuest(ctx context.Context, sw *Worker, i core.Instance, n fcNetwork, snap *core.Snapshot, opts restoreBootstrapOptions) (applied bool, envdVersion string, err error) {
	baseURL, err := sw.envdURL(i)
	if err != nil {
		return false, "", err
	}
	payload := restoreBootstrapPayload{Unfreeze: opts.retainOnThaw != nil}
	token := i.AccessToken
	if opts.fork {
		token = snap.AccessToken
		if len(i.AccessToken) < 32 || i.AccessToken == token {
			return false, "", errors.New("invalid restored guest replacement token")
		}
		payload.RotateAccessToken = i.AccessToken
	}
	if token == "" {
		return false, "", errors.New("missing pre-restore guest token")
	}
	if opts.inlineNetwork {
		if err := validateGuestNetworkInputs(i, n); err != nil {
			return false, "", err
		}
		network, err := buildGuestNetworkPayload(i.Egress, n.Guest, true)
		if err != nil {
			return false, "", err
		}
		payload.GuestNetwork = &network
	}
	payload.RuntimeSync, _, err = restoredRuntimeSync(i, opts.fork)
	if err != nil {
		return false, "", err
	}
	payload.RolloutExports, err = rolloutExports(i)
	if err != nil {
		return false, "", err
	}
	if i.Egress.HasBroker() {
		if f.broker == nil {
			return false, "", errors.New("credential broker provider unavailable")
		}
		broker, err := f.broker.BrokerRestoreFor(i.ID, i.Egress.CredentialRoutes)
		if err != nil {
			return false, "", err
		}
		if broker.CAPEM == "" {
			return false, "", errors.New("credential broker CA unavailable")
		}
		payload.BrokerCA = &restoreBrokerCA{CAPem: broker.CAPEM, EnvVars: broker.EnvVars}
	} else if f.clearRestoredBroker(snap, opts) {
		payload.BrokerCA = &restoreBrokerCA{Clear: true}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return false, "", errors.New("cannot encode guest restore bootstrap")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/bootstrap/restore-v1", bytes.NewReader(body))
	if err != nil {
		return false, "", errors.New("cannot construct guest restore bootstrap")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Access-Token", token)
	req.SetBasicAuth("root", "")
	client := *sw.client
	client.CheckRedirect = stopEnvdRedirect
	var previousRetention bool
	if payload.Unfreeze {
		previousRetention = *opts.retainOnThaw
		*opts.retainOnThaw = true
	}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, "", ctx.Err()
		}
		return false, "", errors.New("guest restore bootstrap transport failed")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusNoContent && len(res.Header.Values(restoreBootstrapHeader)) == 0 {
		// Only a definite downgrade leaves the legacy prerequisites frozen.
		if payload.Unfreeze {
			*opts.retainOnThaw = previousRetention
		}
		return false, "", nil
	}
	if res.StatusCode != http.StatusNoContent || !hasEnvdCapability(res.Header, restoreBootstrapHeader, "applied-v1") {
		return false, "", fmt.Errorf("guest restore bootstrap not acknowledged (HTTP %d)", res.StatusCode)
	}
	drainEnvdAck(res.Body)
	return true, envdVersionHeader(res.Header), nil
}

// The network and frozen mounts are already in place. Older guests require
// separate acknowledgements for each update before the workload can thaw.
func (f *Firecracker) bootstrapRestoredGuestLegacy(ctx context.Context, sw *Worker, i core.Instance, snap *core.Snapshot, opts restoreBootstrapOptions) error {
	if opts.fork {
		if err := sw.expect(ctx, i, http.MethodPost, "/identity/rotate", snap.AccessToken, map[string]string{"accessToken": i.AccessToken}, 204); err != nil {
			return err
		}
		if err := sw.expect(ctx, i, http.MethodGet, "/files?path=%2Fetc%2Fhostname", snap.AccessToken, nil, 401); err != nil {
			return err
		}
		if err := sw.expect(ctx, i, http.MethodPost, "/identity/rotate", snap.AccessToken, map[string]string{"accessToken": snap.AccessToken}, 401); err != nil {
			return err
		}
	}
	if err := sw.syncGuestRuntime(ctx, i, opts.fork); err != nil {
		return err
	}
	if err := f.syncRolloutEnvironment(ctx, sw, i); err != nil {
		return err
	}
	// Never thaw a fork or a rewind with stale broker trust.
	if i.Egress.HasBroker() {
		if f.broker == nil {
			return errors.New("credential broker provider unavailable")
		}
		broker, err := f.broker.BrokerRestoreFor(i.ID, i.Egress.CredentialRoutes)
		if err != nil {
			return err
		}
		if err := sw.syncBrokerCA(ctx, i, i.AccessToken, broker.CAPEM, broker.EnvVars); err != nil {
			return err
		}
	} else if f.clearRestoredBroker(snap, opts) {
		if err := sw.syncBrokerCA(ctx, i, i.AccessToken, "", nil); err != nil {
			return err
		}
	}
	return nil
}
