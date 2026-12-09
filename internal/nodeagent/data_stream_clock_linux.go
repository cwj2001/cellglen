package nodeagent

import (
	"math"
	"os"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sys/unix"
)

func (a *Agent) dataStreamDeadlineLocked(i core.Instance) (dataStreamDeadline, error) {
	// Linux timerfd uses signed nanosecond ktime internally, and zero disarms.
	// Reject unrepresentable or non-positive absolute deadlines rather than
	// silently saturating or disarming lease enforcement.
	seconds, nanos := i.ExpiresAt.Unix(), int64(i.ExpiresAt.Nanosecond())
	if i.ExpiresAt.IsZero() || seconds < 0 || (seconds == 0 && nanos == 0) || seconds > math.MaxInt64/int64(time.Second) || seconds == math.MaxInt64/int64(time.Second) && nanos > math.MaxInt64%int64(time.Second) {
		return dataStreamDeadline{}, errDataStreamClock
	}
	return dataStreamDeadline{deadlineNS: uint64(seconds)*uint64(time.Second) + uint64(nanos)}, nil
}

func dataStreamTimespec(deadline dataStreamDeadline) unix.Timespec {
	return unix.Timespec{
		Sec:  int64(deadline.deadlineNS / uint64(time.Second)),
		Nsec: int64(deadline.deadlineNS % uint64(time.Second)),
	}
}

func checkDataStreamDeadlineCurrent(spec unix.Timespec) error {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_REALTIME, &now) != nil || now.Sec < 0 || now.Nsec < 0 || now.Nsec >= int64(time.Second) {
		return errDataStreamClock
	}
	// Compare split seconds/nanoseconds without overflowing a duration or UnixNano.
	if now.Sec > spec.Sec || now.Sec == spec.Sec && now.Nsec >= spec.Nsec {
		return errDataStreamExpired
	}
	return nil
}

func openDataStreamTimer(deadline dataStreamDeadline) (*os.File, error) {
	fd, err := unix.TimerfdCreate(unix.CLOCK_REALTIME, unix.TFD_CLOEXEC|unix.TFD_NONBLOCK)
	if err != nil {
		return nil, errDataStreamClock
	}
	// A nonblocking descriptor lets os.File use Go's poller: Close interrupts
	// Read rather than leaving a blocked syscall/goroutine behind until expiry.
	timer := os.NewFile(uintptr(fd), "execution-data-lease")
	spec := unix.ItimerSpec{Value: dataStreamTimespec(deadline)}
	if err := unix.TimerfdSettime(fd, unix.TFD_TIMER_ABSTIME, &spec, nil); err != nil {
		_ = timer.Close()
		return nil, errDataStreamClock
	}
	// Recheck after arming, before registering or contacting the guest.
	if err := checkDataStreamDeadlineCurrent(spec.Value); err != nil {
		_ = timer.Close()
		return nil, err
	}
	return timer, nil
}

func rearmDataStreamTimer(timer *os.File, deadline dataStreamDeadline) error {
	raw, err := timer.SyscallConn()
	if err != nil {
		return errDataStreamClock
	}
	spec := unix.ItimerSpec{Value: dataStreamTimespec(deadline)}
	var oldSpec unix.ItimerSpec
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = unix.TimerfdSettime(int(fd), unix.TFD_TIMER_ABSTIME, &spec, &oldSpec)
	}); err != nil {
		return errDataStreamClock
	}
	if setErr != nil {
		return errDataStreamClock
	}
	// oldSpec.Value is zero when the prior deadline had already elapsed (or
	// disarmed) before the kernel installed the replacement deadline. Fail
	// closed rather than racing with an already-waking expiry waiter.
	if oldSpec.Value.Sec < 0 || oldSpec.Value.Nsec < 0 || (oldSpec.Value.Sec == 0 && oldSpec.Value.Nsec == 0) {
		return errDataStreamExpired
	}
	return checkDataStreamDeadlineCurrent(spec.Value)
}
