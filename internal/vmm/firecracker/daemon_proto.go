package firecracker

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// DefaultHelperDaemonSocket is the default root-owned Unix domain socket
	// served by `vmm-helper daemon` (mode 0660 root:<nodeGID>).
	DefaultHelperDaemonSocket = "/run/cellglen/vmm-helper.sock"

	// HelperDaemonSocketEnv overrides daemon socket discovery:
	//   - "off" / "disabled" / "none": force legacy sudo-per-call execution
	//   - canonical absolute path: require that exact daemon socket (fail-closed)
	//   - unset: auto-discover DefaultHelperDaemonSocket for installed helpers
	HelperDaemonSocketEnv = "CELLGLEN_VMM_HELPER_SOCKET"

	// HelperRPCVersion is the wire protocol version for vmm-helper daemon RPCs.
	HelperRPCVersion = 1

	// MaxHelperRPCHeaderBytes bounds the JSON request/response frame header.
	MaxHelperRPCHeaderBytes = 64 << 10

	// MaxHelperRPCArgs bounds argv entries passed over one helper RPC.
	MaxHelperRPCArgs = 560

	// MaxHelperRPCOutputBytes bounds response stdout (accommodating 32,767 max-length `list` rows).
	MaxHelperRPCOutputBytes = 16 << 20
)

// HelperRPCRequest is the framed client-to-daemon request header.
// InputLen raw bytes immediately follow the JSON header on the stream.
type HelperRPCRequest struct {
	Version  int      `json:"version"`
	Verb     string   `json:"verb"`
	Args     []string `json:"args,omitempty"`
	InputLen uint32   `json:"inputLen,omitempty"`
}

// HelperRPCResponse is the framed daemon-to-client response header.
// OutputLen raw bytes immediately follow the JSON header on the stream.
// When HasFD is true, exactly one file descriptor accompanies the 4-byte
// header-length prefix via SCM_RIGHTS.
type HelperRPCResponse struct {
	Version   int    `json:"version"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	OutputLen uint32 `json:"outputLen,omitempty"`
	HasFD     bool   `json:"hasFD,omitempty"`
}

// PeerCredentials reads kernel-authenticated SO_PEERCRED from a Unix stream connection.
func PeerCredentials(conn *net.UnixConn) (unix.Ucred, error) {
	if conn == nil {
		return unix.Ucred{}, errors.New("nil unix connection")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return unix.Ucred{}, err
	}
	var cred *unix.Ucred
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		cred, ctlErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return unix.Ucred{}, err
	}
	if ctlErr != nil {
		return unix.Ucred{}, ctlErr
	}
	if cred == nil {
		return unix.Ucred{}, errors.New("SO_PEERCRED unavailable")
	}
	return *cred, nil
}

// WriteHelperRPCRequest writes a bounded framed RPC request to w.
func WriteHelperRPCRequest(w io.Writer, req HelperRPCRequest, input []byte) error {
	req.Version = HelperRPCVersion
	if len(req.Args) > MaxHelperRPCArgs {
		return errors.New("helper RPC argument count exceeds bound")
	}
	if len(input) > NetworkInputLimit {
		return errors.New("helper RPC input exceeds bound")
	}
	req.InputLen = uint32(len(input))
	hdr, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(hdr) == 0 || len(hdr) > MaxHelperRPCHeaderBytes {
		return errors.New("helper RPC request header exceeds bound")
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(hdr)))
	if err := writeAll(w, prefix[:]); err != nil {
		return err
	}
	if err := writeAll(w, hdr); err != nil {
		return err
	}
	if len(input) > 0 {
		if err := writeAll(w, input); err != nil {
			return err
		}
	}
	return nil
}

// ReadHelperRPCRequest reads and strictly validates a framed RPC request from r.
func ReadHelperRPCRequest(r io.Reader) (HelperRPCRequest, []byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return HelperRPCRequest{}, nil, err
	}
	hdrLen := binary.BigEndian.Uint32(prefix[:])
	if hdrLen == 0 || hdrLen > MaxHelperRPCHeaderBytes {
		return HelperRPCRequest{}, nil, errors.New("invalid helper RPC request header length")
	}
	hdr := make([]byte, hdrLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return HelperRPCRequest{}, nil, err
	}
	var req HelperRPCRequest
	dec := json.NewDecoder(strings.NewReader(string(hdr)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		return HelperRPCRequest{}, nil, errors.New("invalid helper RPC request header")
	}
	if req.Version != HelperRPCVersion || req.Verb == "" || len(req.Args) > MaxHelperRPCArgs || req.InputLen > NetworkInputLimit {
		return HelperRPCRequest{}, nil, errors.New("invalid helper RPC request envelope")
	}
	var input []byte
	if req.InputLen > 0 {
		input = make([]byte, req.InputLen)
		if _, err := io.ReadFull(r, input); err != nil {
			return HelperRPCRequest{}, nil, err
		}
	}
	return req, input, nil
}

// WriteHelperRPCResponse writes a framed RPC response to conn, optionally
// passing one file descriptor via SCM_RIGHTS attached to the 4-byte length prefix.
func WriteHelperRPCResponse(conn *net.UnixConn, resp HelperRPCResponse, output []byte, fd *os.File) error {
	resp.Version = HelperRPCVersion
	if len(output) > MaxHelperRPCOutputBytes {
		return errors.New("helper RPC output exceeds bound")
	}
	resp.OutputLen = uint32(len(output))
	resp.HasFD = fd != nil
	hdr, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if len(hdr) == 0 || len(hdr) > MaxHelperRPCHeaderBytes {
		return errors.New("helper RPC response header exceeds bound")
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(hdr)))
	if fd != nil {
		oob := unix.UnixRights(int(fd.Fd()))
		if err := writePrefixWithOOB(conn, prefix[:], oob); err != nil {
			return err
		}
	} else {
		if err := writeAll(conn, prefix[:]); err != nil {
			return err
		}
	}
	if err := writeAll(conn, hdr); err != nil {
		return err
	}
	if len(output) > 0 {
		if err := writeAll(conn, output); err != nil {
			return err
		}
	}
	return nil
}

// ReadHelperRPCResponse reads a framed RPC response from conn, returning any
// attached SCM_RIGHTS file descriptor opened with O_CLOEXEC.
func ReadHelperRPCResponse(conn *net.UnixConn) (HelperRPCResponse, []byte, *os.File, error) {
	prefix, receivedFD, err := readPrefixWithOOB(conn)
	if err != nil {
		return HelperRPCResponse{}, nil, nil, err
	}
	closeReceived := func() {
		if receivedFD != nil {
			_ = receivedFD.Close()
			receivedFD = nil
		}
	}
	hdrLen := binary.BigEndian.Uint32(prefix[:])
	if hdrLen == 0 || hdrLen > MaxHelperRPCHeaderBytes {
		closeReceived()
		return HelperRPCResponse{}, nil, nil, errors.New("invalid helper RPC response header length")
	}
	hdr := make([]byte, hdrLen)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		closeReceived()
		return HelperRPCResponse{}, nil, nil, err
	}
	var resp HelperRPCResponse
	dec := json.NewDecoder(strings.NewReader(string(hdr)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil || dec.Decode(new(any)) != io.EOF {
		closeReceived()
		return HelperRPCResponse{}, nil, nil, errors.New("invalid helper RPC response header")
	}
	if resp.Version != HelperRPCVersion || resp.OutputLen > MaxHelperRPCOutputBytes {
		closeReceived()
		return HelperRPCResponse{}, nil, nil, errors.New("invalid helper RPC response envelope")
	}
	if resp.HasFD && receivedFD == nil {
		return HelperRPCResponse{}, nil, nil, errors.New("helper RPC response missing promised file descriptor")
	}
	if !resp.HasFD && receivedFD != nil {
		closeReceived()
		return HelperRPCResponse{}, nil, nil, errors.New("helper RPC response carried unexpected file descriptor")
	}
	var output []byte
	if resp.OutputLen > 0 {
		output = make([]byte, resp.OutputLen)
		if _, err := io.ReadFull(conn, output); err != nil {
			closeReceived()
			return HelperRPCResponse{}, nil, nil, err
		}
	}
	return resp, output, receivedFD, nil
}

func writePrefixWithOOB(conn *net.UnixConn, prefix []byte, oob []byte) error {
	sent := 0
	for sent < len(prefix) {
		var curOOB []byte
		if sent == 0 {
			curOOB = oob
		}
		n, oobn, err := conn.WriteMsgUnix(prefix[sent:], curOOB, nil)
		if err != nil {
			return err
		}
		if sent == 0 && len(curOOB) > 0 && oobn != len(curOOB) {
			return errors.New("short SCM_RIGHTS send")
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		sent += n
	}
	return nil
}

func readPrefixWithOOB(conn *net.UnixConn) ([4]byte, *os.File, error) {
	var prefix [4]byte
	var gotFD *os.File
	closeGot := func() {
		if gotFD != nil {
			_ = gotFD.Close()
			gotFD = nil
		}
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return prefix, nil, err
	}
	oobBuf := make([]byte, unix.CmsgSpace(4*4))
	got := 0
	for got < len(prefix) {
		var n, oobn, flags int
		var recvErr error
		if err := raw.Read(func(fd uintptr) bool {
			n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), prefix[got:], oobBuf, unix.MSG_CMSG_CLOEXEC)
			if errors.Is(recvErr, unix.EAGAIN) || errors.Is(recvErr, unix.EWOULDBLOCK) {
				return false
			}
			return true
		}); err != nil {
			closeGot()
			return prefix, nil, err
		}
		if recvErr != nil {
			if errors.Is(recvErr, unix.EINTR) {
				continue
			}
			closeGot()
			return prefix, nil, recvErr
		}
		var extraFDErr error
		if oobn > 0 {
			cmsgs, parseErr := unix.ParseSocketControlMessage(oobBuf[:oobn])
			if parseErr != nil {
				closeGot()
				return prefix, nil, parseErr
			}
			for _, cmsg := range cmsgs {
				if cmsg.Header.Level != unix.SOL_SOCKET || cmsg.Header.Type != unix.SCM_RIGHTS {
					continue
				}
				fds, fdErr := unix.ParseUnixRights(&cmsg)
				if fdErr != nil {
					closeGot()
					return prefix, nil, fdErr
				}
				for _, rfd := range fds {
					if flags&unix.MSG_CTRUNC != 0 || extraFDErr != nil || gotFD != nil {
						_ = unix.Close(rfd)
						if flags&unix.MSG_CTRUNC == 0 && extraFDErr == nil {
							extraFDErr = errors.New("unexpected extra file descriptor in helper RPC")
						}
						continue
					}
					gotFD = os.NewFile(uintptr(rfd), "helper-rpc-fd")
				}
			}
		}
		if flags&unix.MSG_CTRUNC != 0 {
			closeGot()
			return prefix, nil, errors.New("truncated SCM_RIGHTS control message")
		}
		if extraFDErr != nil {
			closeGot()
			return prefix, nil, extraFDErr
		}
		if n == 0 {
			closeGot()
			return prefix, nil, io.ErrUnexpectedEOF
		}
		got += n
	}
	return prefix, gotFD, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// IsInstalledHelperPath reports whether helper looks like a real installed
// vmm-helper binary path rather than a temporary test fake helper script.
func IsInstalledHelperPath(helper string) bool {
	if !filepath.IsAbs(helper) || filepath.Clean(helper) != helper {
		return false
	}
	if filepath.Base(helper) != "vmm-helper" {
		return false
	}
	for _, tmp := range []string{"/tmp", "/var/tmp", filepath.Clean(os.TempDir())} {
		if tmp == "" || tmp == "/" {
			continue
		}
		if helper == tmp || strings.HasPrefix(helper, tmp+"/") {
			return false
		}
	}
	return true
}

func formatDaemonRPCError(verb, msg string) error {
	if msg == "" {
		return fmt.Errorf("vmm-helper daemon refused %s", verb)
	}
	return fmt.Errorf("vmm-helper: %s", msg)
}
