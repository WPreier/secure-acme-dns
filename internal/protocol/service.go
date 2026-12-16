// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"context"
	"time"

	"golang.org/x/sys/unix"
)

// Issuer is the private protocol. A handler must authenticate the agent
// before calling it. A zero clock reading prohibits new effects.
type Issuer interface {
	Submit(context.Context, Submission) (Result, int)
	Lookup(context.Context, string) (Delivery, int)
	Activate(context.Context, Receipt) (Result, int)
}

func TrustedTime() time.Time {
	var clock unix.Timex
	state, err := unix.Adjtimex(&clock) // modes=0: read-only
	if err != nil || state == unix.TIME_ERROR || clock.Status&unix.STA_UNSYNC != 0 {
		return time.Time{}
	}
	return time.Now().UTC()
}

func Unavailable(ref string) (Result, int) {
	return Result{Reference: ref, Error: "UNAVAILABLE"}, 503
}
