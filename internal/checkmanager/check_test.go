//go:build go1.25

package checkmanager

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		logger, getLogs := newLogger()
		var failing atomic.Bool

		check := NewCheck(ctx, CheckConfig{
			Name:     "foo",
			Timeout:  30 * time.Second,
			Interval: time.Minute,
			Failures: 2,
			Callback: func(ctx context.Context) error {
				time.Sleep(time.Millisecond)
				if failing.Load() {
					return errors.New("oops")
				}
				return nil
			},
			noJitter: true,
		}, logger)

		synctest.Wait() // pause until the callback above sleeps
		assert.Equal(t, "unhealthy", check.State(), "before initial check")
		assert.Equal(t, "", getLogs())

		time.Sleep(2 * time.Millisecond)
		assert.Equal(t, "", check.State(), "after initial check")
		assert.Equal(t, "", getLogs())

		time.Sleep(time.Second)
		failing.Store(true)

		time.Sleep(time.Minute)
		assert.Equal(t, "", check.State(), "started failing")
		assert.Equal(t, "level=ERROR msg='check was unsuccessful' health_check=foo state=pending error=oops\n", getLogs())

		time.Sleep(time.Minute)
		assert.Equal(t, "", check.State(), "almost unhealthy")
		assert.Equal(t, "", getLogs())

		time.Sleep(time.Minute)
		assert.Equal(t, "unhealthy", check.State(), "becomes unhealthy")
		assert.Equal(t, "level=ERROR msg='check has become unhealthy' health_check=foo state=error error=oops\n", getLogs())

		// expect two reminders in 5 minutes
		time.Sleep(12 * time.Minute)
		assert.Equal(t, "unhealthy", check.State(), "still unhealthy")
		assert.Equal(t, `level=ERROR msg='check is still unhealthy' health_check=foo state=error error=oops
level=ERROR msg='check is still unhealthy' health_check=foo state=error error=oops
`, getLogs())

		failing.Store(false)
		time.Sleep(time.Minute)
		assert.Equal(t, "", check.State(), "healthy again")
		assert.Equal(t, "level=INFO msg='check recovered to a healthy state' health_check=foo state=ok\n", getLogs())

		cancel()
		<-check.done
	})
}

func TestCheckInitial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		logger, getLogs := newLogger()
		check := NewCheck(ctx, CheckConfig{
			Name:     "foo",
			Timeout:  30 * time.Second,
			Interval: time.Minute,
			Callback: func(ctx context.Context) error {
				time.Sleep(time.Millisecond)
				return errors.New("meh")
			},
		}, logger)

		synctest.Wait()
		assert.Equal(t, "unhealthy", check.State(), "before initial check")
		assert.Equal(t, "", getLogs())

		time.Sleep(time.Second)
		assert.Equal(t, "unhealthy", check.State(), "initial failure")
		assert.Equal(t, "level=ERROR msg='initial check failed' health_check=foo state=error error=meh\n", getLogs())

		cancel()
		<-check.done
	})
}

func TestCheckStuck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		logger, getLogs := newLogger()
		check := NewCheck(ctx, CheckConfig{
			Name:     "foo",
			Timeout:  30 * time.Second,
			Interval: time.Minute,
			Callback: func(ctx context.Context) error {
				time.Sleep(time.Hour)
				return context.DeadlineExceeded
			},
		}, logger)

		synctest.Wait()
		assert.Equal(t, "unhealthy", check.State(), "before initial check")
		assert.Equal(t, "", getLogs())

		time.Sleep(time.Minute)
		assert.Equal(t, "unhealthy", check.State(), "not stuck yet")
		assert.Equal(t, "", getLogs())

		time.Sleep(time.Minute + time.Millisecond)
		assert.Equal(t, "stuck", check.State(), "still stuck")
		assert.Equal(t, "", getLogs())

		time.Sleep(time.Hour - 2*time.Minute)
		assert.Equal(t, "unhealthy", check.State(), "eventually fails")
		assert.Equal(t, "level=ERROR msg='initial check failed' health_check=foo state=error error='context deadline exceeded'\n", getLogs())

		cancel()
		<-check.done
	})
}

func newLogger() (*slog.Logger, func() string) {
	b := new(bytes.Buffer)
	logger := slog.New(slog.NewTextHandler(b, &slog.HandlerOptions{
		ReplaceAttr: stripTimestamp,
	}))
	getLogs := func() string {
		s := strings.ReplaceAll(b.String(), `"`, `'`)
		b.Reset()
		return s
	}
	return logger, getLogs
}

func stripTimestamp(groups []string, a slog.Attr) slog.Attr {
	if a.Key == slog.TimeKey && len(groups) == 0 {
		return slog.Attr{}
	}
	return a
}
