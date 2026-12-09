// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// protoCodec is implemented by every ConnectRPC request/response message.
type protoMessage interface {
	marshalProto() []byte
	unmarshalProto([]byte) error
}

// ---- process.Process messages ----

type PTYSize struct {
	Cols uint32 `json:"cols,omitempty"`
	Rows uint32 `json:"rows,omitempty"`
}

func (m *PTYSize) marshalProto() []byte {
	var out []byte
	if m.Cols != 0 {
		out = appendVarintField(out, 1, uint64(m.Cols))
	}
	if m.Rows != 0 {
		out = appendVarintField(out, 2, uint64(m.Rows))
	}
	return out
}

func (m *PTYSize) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Cols = varintToUint32(v)
			b = b[vn:]
		case fn == 2 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Rows = varintToUint32(v)
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type PTY struct {
	Size *PTYSize `json:"size,omitempty"`
}

func (m *PTY) marshalProto() []byte {
	var out []byte
	if m.Size != nil {
		out = appendMessageField(out, 1, m.Size.marshalProto())
	}
	return out
}

func (m *PTY) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Size == nil {
				m.Size = &PTYSize{}
			}
			if err := m.Size.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type ProcessConfig struct {
	Cmd      string            `json:"cmd,omitempty"`
	Args     []string          `json:"args,omitempty"`
	Envs     map[string]string `json:"envs,omitempty"`
	Cwd      *string           `json:"cwd,omitempty"`
	ClearEnv bool              `json:"clearEnv,omitempty"`
}

func (m *ProcessConfig) marshalProto() []byte {
	var out []byte
	if m.Cmd != "" {
		out = appendStringField(out, 1, m.Cmd)
	}
	for _, a := range m.Args {
		out = appendStringField(out, 2, a)
	}
	if len(m.Envs) > 0 {
		keys := make([]string, 0, len(m.Envs))
		for k := range m.Envs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = appendMapEntry(out, 3, k, m.Envs[k])
		}
	}
	if m.Cwd != nil {
		out = appendStringField(out, 4, *m.Cwd)
	}
	if m.ClearEnv {
		out = appendBoolField(out, 5, true)
	}
	return out
}

func (m *ProcessConfig) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Cmd = s
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Args = append(m.Args, s)
			b = b[vn:]
		case fn == 3 && wt == wireBytes:
			k, v, vn, err := consumeMapEntry(b)
			if err != nil {
				return err
			}
			if m.Envs == nil {
				m.Envs = make(map[string]string)
			}
			m.Envs[k] = v
			b = b[vn:]
		case fn == 4 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Cwd = &s
			b = b[vn:]
		case fn == 5 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ClearEnv = v != 0
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

// UnmarshalJSON accepts both camelCase ("clearEnv") and snake_case ("clear_env").
func (m *ProcessConfig) UnmarshalJSON(data []byte) error {
	type raw struct {
		Cmd       string            `json:"cmd"`
		Args      []string          `json:"args"`
		Envs      map[string]string `json:"envs"`
		Cwd       *string           `json:"cwd"`
		ClearEnv  *bool             `json:"clearEnv"`
		ClearEnv2 *bool             `json:"clear_env"`
	}
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	m.Cmd = r.Cmd
	m.Args = r.Args
	m.Envs = r.Envs
	m.Cwd = r.Cwd
	if r.ClearEnv != nil {
		m.ClearEnv = *r.ClearEnv
	} else if r.ClearEnv2 != nil {
		m.ClearEnv = *r.ClearEnv2
	}
	return nil
}

type ListRequest struct{}

func (m *ListRequest) marshalProto() []byte { return nil }
func (m *ListRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		_, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		sn, err := skipField(b, wt, 0)
		if err != nil {
			return err
		}
		b = b[sn:]
	}
	return nil
}

type ProcessInfo struct {
	Config *ProcessConfig `json:"config,omitempty"`
	PID    uint32         `json:"pid,omitempty"`
	Tag    *string        `json:"tag,omitempty"`
}

func (m *ProcessInfo) marshalProto() []byte {
	var out []byte
	if m.Config != nil {
		out = appendMessageField(out, 1, m.Config.marshalProto())
	}
	if m.PID != 0 {
		out = appendVarintField(out, 2, uint64(m.PID))
	}
	if m.Tag != nil {
		out = appendStringField(out, 3, *m.Tag)
	}
	return out
}

func (m *ProcessInfo) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Config = &ProcessConfig{}
			if err := m.Config.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 2 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.PID = varintToUint32(v)
			b = b[vn:]
		case fn == 3 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Tag = &s
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type ListResponse struct {
	Processes []*ProcessInfo `json:"processes,omitempty"`
}

func (m *ListResponse) marshalProto() []byte {
	var out []byte
	for _, p := range m.Processes {
		if p != nil {
			out = appendMessageField(out, 1, p.marshalProto())
		}
	}
	return out
}

func (m *ListResponse) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			item := &ProcessInfo{}
			if err := item.unmarshalProto(raw); err != nil {
				return err
			}
			m.Processes = append(m.Processes, item)
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type StartRequest struct {
	Process *ProcessConfig `json:"process,omitempty"`
	PTY     *PTY           `json:"pty,omitempty"`
	Tag     *string        `json:"tag,omitempty"`
	Stdin   *bool          `json:"stdin,omitempty"`
}

func (m *StartRequest) marshalProto() []byte {
	var out []byte
	if m.Process != nil {
		out = appendMessageField(out, 1, m.Process.marshalProto())
	}
	if m.PTY != nil {
		out = appendMessageField(out, 2, m.PTY.marshalProto())
	}
	if m.Tag != nil {
		out = appendStringField(out, 3, *m.Tag)
	}
	if m.Stdin != nil {
		out = appendBoolField(out, 4, *m.Stdin)
	}
	return out
}

func (m *StartRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Process == nil {
				m.Process = &ProcessConfig{}
			}
			if err := m.Process.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.PTY == nil {
				m.PTY = &PTY{}
			}
			if err := m.PTY.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 3 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Tag = &s
			b = b[vn:]
		case fn == 4 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			bv := v != 0
			m.Stdin = &bv
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type ProcessSelector struct {
	PID *uint32 `json:"pid,omitempty"`
	Tag *string `json:"tag,omitempty"`
}

func (m *ProcessSelector) marshalProto() []byte {
	var out []byte
	if m.PID != nil {
		out = appendVarintField(out, 1, uint64(*m.PID))
	} else if m.Tag != nil {
		out = appendStringField(out, 2, *m.Tag)
	}
	return out
}

func (m *ProcessSelector) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			u := varintToUint32(v)
			m.PID = &u
			m.Tag = nil
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Tag = &s
			m.PID = nil
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type UpdateRequest struct {
	Process *ProcessSelector `json:"process,omitempty"`
	PTY     *PTY             `json:"pty,omitempty"`
}

func (m *UpdateRequest) marshalProto() []byte {
	var out []byte
	if m.Process != nil {
		out = appendMessageField(out, 1, m.Process.marshalProto())
	}
	if m.PTY != nil {
		out = appendMessageField(out, 2, m.PTY.marshalProto())
	}
	return out
}

func (m *UpdateRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Process == nil {
				m.Process = &ProcessSelector{}
			}
			if err := m.Process.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.PTY == nil {
				m.PTY = &PTY{}
			}
			if err := m.PTY.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type EmptyMessage struct{}

func (m *EmptyMessage) marshalProto() []byte { return nil }
func (m *EmptyMessage) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		_, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		sn, err := skipField(b, wt, 0)
		if err != nil {
			return err
		}
		b = b[sn:]
	}
	return nil
}

type ProcessStartEvent struct {
	PID uint32 `json:"pid"`
}

func (m *ProcessStartEvent) marshalProto() []byte {
	var out []byte
	if m.PID != 0 {
		out = appendVarintField(out, 1, uint64(m.PID))
	}
	return out
}

type ProcessDataEvent struct {
	Stdout []byte `json:"stdout,omitempty"`
	Stderr []byte `json:"stderr,omitempty"`
	PTY    []byte `json:"pty,omitempty"`
}

func (m *ProcessDataEvent) marshalProto() []byte {
	var out []byte
	if m.Stdout != nil {
		out = appendBytesField(out, 1, m.Stdout)
	} else if m.Stderr != nil {
		out = appendBytesField(out, 2, m.Stderr)
	} else if m.PTY != nil {
		out = appendBytesField(out, 3, m.PTY)
	}
	return out
}

type ProcessEndEvent struct {
	ExitCode int32   `json:"exitCode,omitempty"`
	Exited   bool    `json:"exited,omitempty"`
	Status   string  `json:"status,omitempty"`
	Error    *string `json:"error,omitempty"`
}

func (m *ProcessEndEvent) marshalProto() []byte {
	var out []byte
	if m.ExitCode != 0 {
		out = appendSint32Field(out, 1, m.ExitCode)
	}
	if m.Exited {
		out = appendBoolField(out, 2, true)
	}
	if m.Status != "" {
		out = appendStringField(out, 3, m.Status)
	}
	if m.Error != nil {
		out = appendStringField(out, 4, *m.Error)
	}
	return out
}

type KeepAliveEvent struct{}

func (m *KeepAliveEvent) marshalProto() []byte { return nil }

type ProcessEvent struct {
	Start     *ProcessStartEvent `json:"start,omitempty"`
	Data      *ProcessDataEvent  `json:"data,omitempty"`
	End       *ProcessEndEvent   `json:"end,omitempty"`
	KeepAlive *KeepAliveEvent    `json:"keepalive,omitempty"`
}

func (m *ProcessEvent) marshalProto() []byte {
	var out []byte
	if m.Start != nil {
		out = appendMessageField(out, 1, m.Start.marshalProto())
	} else if m.Data != nil {
		out = appendMessageField(out, 2, m.Data.marshalProto())
	} else if m.End != nil {
		out = appendMessageField(out, 3, m.End.marshalProto())
	} else if m.KeepAlive != nil {
		out = appendMessageField(out, 4, m.KeepAlive.marshalProto())
	}
	return out
}

type ProcessStreamResponse struct {
	Event *ProcessEvent `json:"event,omitempty"`
}

func (m *ProcessStreamResponse) marshalProto() []byte {
	if m.Event == nil {
		return nil
	}
	return appendMessageField(nil, 1, m.Event.marshalProto())
}

func (m *ProcessStreamResponse) unmarshalProto(b []byte) error { return nil }

type ProcessInput struct {
	Stdin []byte `json:"stdin,omitempty"`
	PTY   []byte `json:"pty,omitempty"`
}

func (m *ProcessInput) marshalProto() []byte {
	var out []byte
	if m.Stdin != nil {
		out = appendBytesField(out, 1, m.Stdin)
	} else if m.PTY != nil {
		out = appendBytesField(out, 2, m.PTY)
	}
	return out
}

func (m *ProcessInput) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			v, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Stdin = v
			m.PTY = nil
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			v, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.PTY = v
			m.Stdin = nil
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type SendInputRequest struct {
	Process *ProcessSelector `json:"process,omitempty"`
	Input   *ProcessInput    `json:"input,omitempty"`
}

func (m *SendInputRequest) marshalProto() []byte {
	var out []byte
	if m.Process != nil {
		out = appendMessageField(out, 1, m.Process.marshalProto())
	}
	if m.Input != nil {
		out = appendMessageField(out, 2, m.Input.marshalProto())
	}
	return out
}

func (m *SendInputRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Process == nil {
				m.Process = &ProcessSelector{}
			}
			if err := m.Process.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Input == nil {
				m.Input = &ProcessInput{}
			}
			if err := m.Input.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type StreamInputStart struct {
	Process *ProcessSelector `json:"process,omitempty"`
}

func (m *StreamInputStart) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Process == nil {
				m.Process = &ProcessSelector{}
			}
			if err := m.Process.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type StreamInputData struct {
	Input *ProcessInput `json:"input,omitempty"`
}

func (m *StreamInputData) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 2 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Input == nil {
				m.Input = &ProcessInput{}
			}
			if err := m.Input.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type StreamInputRequest struct {
	Start     *StreamInputStart `json:"start,omitempty"`
	Data      *StreamInputData  `json:"data,omitempty"`
	KeepAlive *KeepAliveEvent   `json:"keepalive,omitempty"`
}

func (m *StreamInputRequest) marshalProto() []byte { return nil }

func (m *StreamInputRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Start = &StreamInputStart{}
			m.Data = nil
			m.KeepAlive = nil
			if err := m.Start.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Data = &StreamInputData{}
			m.Start = nil
			m.KeepAlive = nil
			if err := m.Data.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 3 && wt == wireBytes:
			_, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.KeepAlive = &KeepAliveEvent{}
			m.Start = nil
			m.Data = nil
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type SignalValue int32

const (
	SignalUnspecified SignalValue = 0
	SignalSIGKILL     SignalValue = 9
	SignalSIGTERM     SignalValue = 15
)

func (s *SignalValue) UnmarshalJSON(data []byte) error {
	var num int32
	if err := json.Unmarshal(data, &num); err == nil {
		*s = SignalValue(num)
		return nil
	}
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return fmt.Errorf("invalid signal: %w", err)
	}
	switch name {
	case "SIGNAL_UNSPECIFIED", "":
		*s = SignalUnspecified
	case "SIGNAL_SIGTERM":
		*s = SignalSIGTERM
	case "SIGNAL_SIGKILL":
		*s = SignalSIGKILL
	default:
		return fmt.Errorf("unknown signal %q", name)
	}
	return nil
}

func (s SignalValue) MarshalJSON() ([]byte, error) {
	switch s {
	case SignalUnspecified:
		return json.Marshal("SIGNAL_UNSPECIFIED")
	case SignalSIGTERM:
		return json.Marshal("SIGNAL_SIGTERM")
	case SignalSIGKILL:
		return json.Marshal("SIGNAL_SIGKILL")
	default:
		return json.Marshal(int32(s))
	}
}

type SendSignalRequest struct {
	Process *ProcessSelector `json:"process,omitempty"`
	Signal  SignalValue      `json:"signal,omitempty"`
}

func (m *SendSignalRequest) marshalProto() []byte {
	var out []byte
	if m.Process != nil {
		out = appendMessageField(out, 1, m.Process.marshalProto())
	}
	if m.Signal != 0 {
		out = appendVarintField(out, 2, uint64(int32(m.Signal)))
	}
	return out
}

func (m *SendSignalRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Process == nil {
				m.Process = &ProcessSelector{}
			}
			if err := m.Process.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		case fn == 2 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Signal = SignalValue(int32(v))
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type ProcessSelectorRequest struct {
	Process *ProcessSelector `json:"process,omitempty"`
}

func (m *ProcessSelectorRequest) marshalProto() []byte {
	if m.Process == nil {
		return nil
	}
	return appendMessageField(nil, 1, m.Process.marshalProto())
}

func (m *ProcessSelectorRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			raw, vn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			if m.Process == nil {
				m.Process = &ProcessSelector{}
			}
			if err := m.Process.unmarshalProto(raw); err != nil {
				return err
			}
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

// ---- filesystem.Filesystem messages ----

type FileType int32

const (
	FileTypeUnspecified FileType = 0
	FileTypeFile        FileType = 1
	FileTypeDirectory   FileType = 2
	FileTypeSymlink     FileType = 3
)

func (t FileType) MarshalJSON() ([]byte, error) {
	switch t {
	case FileTypeFile:
		return json.Marshal("FILE_TYPE_FILE")
	case FileTypeDirectory:
		return json.Marshal("FILE_TYPE_DIRECTORY")
	case FileTypeSymlink:
		return json.Marshal("FILE_TYPE_SYMLINK")
	default:
		return json.Marshal("FILE_TYPE_UNSPECIFIED")
	}
}

func (t *FileType) UnmarshalJSON(data []byte) error {
	var num int32
	if err := json.Unmarshal(data, &num); err == nil {
		*t = FileType(num)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	switch s {
	case "FILE_TYPE_FILE":
		*t = FileTypeFile
	case "FILE_TYPE_DIRECTORY":
		*t = FileTypeDirectory
	case "FILE_TYPE_SYMLINK":
		*t = FileTypeSymlink
	default:
		*t = FileTypeUnspecified
	}
	return nil
}

type ProtoInt64 int64

// MarshalJSON uses Proto3 JSON string encoding for int64 values.
func (v ProtoInt64) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatInt(int64(v), 10))
}

func (v *ProtoInt64) UnmarshalJSON(data []byte) error {
	var n int64
	if err := json.Unmarshal(data, &n); err == nil {
		*v = ProtoInt64(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*v = ProtoInt64(parsed)
	return nil
}

type EntryInfo struct {
	Name          string            `json:"name,omitempty"`
	Type          FileType          `json:"type,omitempty"`
	Path          string            `json:"path,omitempty"`
	Size          ProtoInt64        `json:"size,omitempty"`
	Mode          uint32            `json:"mode,omitempty"`
	Permissions   string            `json:"permissions,omitempty"`
	Owner         string            `json:"owner,omitempty"`
	Group         string            `json:"group,omitempty"`
	ModifiedTime  *time.Time        `json:"modifiedTime,omitempty"`
	SymlinkTarget *string           `json:"symlinkTarget,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	IsSymlink     bool              `json:"isSymlink,omitempty"`
}

func (m *EntryInfo) marshalProto() []byte {
	var out []byte
	if m.Name != "" {
		out = appendStringField(out, 1, m.Name)
	}
	if m.Type != FileTypeUnspecified {
		out = appendVarintField(out, 2, uint64(int32(m.Type)))
	}
	if m.Path != "" {
		out = appendStringField(out, 3, m.Path)
	}
	if m.Size != 0 {
		out = appendVarintField(out, 4, uint64(int64(m.Size)))
	}
	if m.Mode != 0 {
		out = appendVarintField(out, 5, uint64(m.Mode))
	}
	if m.Permissions != "" {
		out = appendStringField(out, 6, m.Permissions)
	}
	if m.Owner != "" {
		out = appendStringField(out, 7, m.Owner)
	}
	if m.Group != "" {
		out = appendStringField(out, 8, m.Group)
	}
	if m.ModifiedTime != nil {
		utc := m.ModifiedTime.UTC()
		out = appendTimestamp(out, 9, utc.Unix(), int32(utc.Nanosecond()))
	}
	if m.SymlinkTarget != nil {
		out = appendStringField(out, 10, *m.SymlinkTarget)
	}
	if len(m.Metadata) > 0 {
		keys := make([]string, 0, len(m.Metadata))
		for k := range m.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = appendMapEntry(out, 11, k, m.Metadata[k])
		}
	}
	if m.IsSymlink {
		out = appendBoolField(out, 12, true)
	}
	return out
}

type PathRequest struct {
	Path string `json:"path,omitempty"`
}

func (m *PathRequest) marshalProto() []byte {
	if m.Path == "" {
		return nil
	}
	return appendStringField(nil, 1, m.Path)
}

func (m *PathRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Path = s
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type EntryResponse struct {
	Entry *EntryInfo `json:"entry,omitempty"`
}

func (m *EntryResponse) marshalProto() []byte {
	if m.Entry == nil {
		return nil
	}
	return appendMessageField(nil, 1, m.Entry.marshalProto())
}

func (m *EntryResponse) unmarshalProto(b []byte) error { return nil }

type MoveRequest struct {
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
}

func (m *MoveRequest) marshalProto() []byte {
	var out []byte
	if m.Source != "" {
		out = appendStringField(out, 1, m.Source)
	}
	if m.Destination != "" {
		out = appendStringField(out, 2, m.Destination)
	}
	return out
}

func (m *MoveRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Source = s
			b = b[vn:]
		case fn == 2 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Destination = s
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type ListDirRequest struct {
	Path  string `json:"path,omitempty"`
	Depth uint32 `json:"depth,omitempty"`
}

func (m *ListDirRequest) marshalProto() []byte {
	var out []byte
	if m.Path != "" {
		out = appendStringField(out, 1, m.Path)
	}
	if m.Depth != 0 {
		out = appendVarintField(out, 2, uint64(m.Depth))
	}
	return out
}

func (m *ListDirRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Path = s
			b = b[vn:]
		case fn == 2 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Depth = varintToUint32(v)
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type ListDirResponse struct {
	Entries []*EntryInfo `json:"entries,omitempty"`
}

func (m *ListDirResponse) marshalProto() []byte {
	var out []byte
	for _, e := range m.Entries {
		if e != nil {
			out = appendMessageField(out, 1, e.marshalProto())
		}
	}
	return out
}

func (m *ListDirResponse) unmarshalProto(b []byte) error { return nil }

type WatchRequest struct {
	Path               string `json:"path,omitempty"`
	Recursive          bool   `json:"recursive,omitempty"`
	IncludeEntry       bool   `json:"includeEntry,omitempty"`
	AllowNetworkMounts bool   `json:"allowNetworkMounts,omitempty"`
}

func (m *WatchRequest) UnmarshalJSON(data []byte) error {
	type raw struct {
		Path                string `json:"path"`
		Recursive           bool   `json:"recursive"`
		IncludeEntry        *bool  `json:"includeEntry"`
		IncludeEntry2       *bool  `json:"include_entry"`
		AllowNetworkMounts  *bool  `json:"allowNetworkMounts"`
		AllowNetworkMounts2 *bool  `json:"allow_network_mounts"`
	}
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	m.Path = r.Path
	m.Recursive = r.Recursive
	if r.IncludeEntry != nil {
		m.IncludeEntry = *r.IncludeEntry
	} else if r.IncludeEntry2 != nil {
		m.IncludeEntry = *r.IncludeEntry2
	}
	if r.AllowNetworkMounts != nil {
		m.AllowNetworkMounts = *r.AllowNetworkMounts
	} else if r.AllowNetworkMounts2 != nil {
		m.AllowNetworkMounts = *r.AllowNetworkMounts2
	}
	return nil
}

func (m *WatchRequest) marshalProto() []byte {
	var out []byte
	if m.Path != "" {
		out = appendStringField(out, 1, m.Path)
	}
	if m.Recursive {
		out = appendBoolField(out, 2, true)
	}
	if m.IncludeEntry {
		out = appendBoolField(out, 3, true)
	}
	if m.AllowNetworkMounts {
		out = appendBoolField(out, 4, true)
	}
	return out
}

func (m *WatchRequest) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.Path = s
			b = b[vn:]
		case fn == 2 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Recursive = v != 0
			b = b[vn:]
		case fn == 3 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.IncludeEntry = v != 0
			b = b[vn:]
		case fn == 4 && wt == wireVarint:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.AllowNetworkMounts = v != 0
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type EventType int32

const (
	EventTypeUnspecified EventType = 0
	EventTypeCreate      EventType = 1
	EventTypeWrite       EventType = 2
	EventTypeRemove      EventType = 3
	EventTypeRename      EventType = 4
	EventTypeChmod       EventType = 5
)

func (e EventType) MarshalJSON() ([]byte, error) {
	switch e {
	case EventTypeCreate:
		return json.Marshal("EVENT_TYPE_CREATE")
	case EventTypeWrite:
		return json.Marshal("EVENT_TYPE_WRITE")
	case EventTypeRemove:
		return json.Marshal("EVENT_TYPE_REMOVE")
	case EventTypeRename:
		return json.Marshal("EVENT_TYPE_RENAME")
	case EventTypeChmod:
		return json.Marshal("EVENT_TYPE_CHMOD")
	default:
		return json.Marshal("EVENT_TYPE_UNSPECIFIED")
	}
}

type FilesystemEvent struct {
	Name  string     `json:"name,omitempty"`
	Type  EventType  `json:"type,omitempty"`
	Entry *EntryInfo `json:"entry,omitempty"`
}

func (m *FilesystemEvent) marshalProto() []byte {
	var out []byte
	if m.Name != "" {
		out = appendStringField(out, 1, m.Name)
	}
	if m.Type != EventTypeUnspecified {
		out = appendVarintField(out, 2, uint64(int32(m.Type)))
	}
	if m.Entry != nil {
		out = appendMessageField(out, 3, m.Entry.marshalProto())
	}
	return out
}

type WatchStartEvent struct{}

type WatchDirResponse struct {
	Start      *WatchStartEvent `json:"start,omitempty"`
	Filesystem *FilesystemEvent `json:"filesystem,omitempty"`
	KeepAlive  *KeepAliveEvent  `json:"keepalive,omitempty"`
}

func (m *WatchDirResponse) marshalProto() []byte {
	var out []byte
	if m.Start != nil {
		out = appendMessageField(out, 1, nil)
	} else if m.Filesystem != nil {
		out = appendMessageField(out, 2, m.Filesystem.marshalProto())
	} else if m.KeepAlive != nil {
		out = appendMessageField(out, 3, nil)
	}
	return out
}

func (m *WatchDirResponse) unmarshalProto(b []byte) error { return nil }

type WatcherIDMessage struct {
	WatcherID string `json:"watcherId,omitempty"`
}

func (m *WatcherIDMessage) UnmarshalJSON(data []byte) error {
	type raw struct {
		ID1 string `json:"watcherId"`
		ID2 string `json:"watcher_id"`
	}
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	if r.ID1 != "" {
		m.WatcherID = r.ID1
	} else {
		m.WatcherID = r.ID2
	}
	return nil
}

func (m *WatcherIDMessage) marshalProto() []byte {
	if m.WatcherID == "" {
		return nil
	}
	return appendStringField(nil, 1, m.WatcherID)
}

func (m *WatcherIDMessage) unmarshalProto(b []byte) error {
	for len(b) > 0 {
		fn, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == wireBytes:
			s, vn, err := consumeString(b)
			if err != nil {
				return err
			}
			m.WatcherID = s
			b = b[vn:]
		default:
			sn, err := skipField(b, wt, 0)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type GetWatcherEventsResponse struct {
	Events []*FilesystemEvent `json:"events,omitempty"`
}

func (m *GetWatcherEventsResponse) marshalProto() []byte {
	var out []byte
	for _, ev := range m.Events {
		if ev != nil {
			out = appendMessageField(out, 1, ev.marshalProto())
		}
	}
	return out
}

func (m *GetWatcherEventsResponse) unmarshalProto(b []byte) error { return nil }
