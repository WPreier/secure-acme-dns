//go:build integration

// SPDX-License-Identifier: Apache-2.0

package consumer

import "testing"

func TestLiveRollback(t *testing.T) {
	for _, kind := range []string{"nginx", "apache", "sedat"} {
		t.Run(kind, func(t *testing.T) { exerciseRollback(t, kind, true) })
	}
}
