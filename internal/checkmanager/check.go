package checkmanager

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"
)

// Check configures a callback that is invoked periodically. When the check
// returns an error multiple times, the service's health endpoint will return an
// error.
type CheckConfig struct {
	Name     string        // Name to associate with the check
	Timeout  time.Duration // Timeout for each invocation
	Interval time.Duration // Interval to sleep between invocations
	Reminder time.Duration // Repeat failed check messages this often
	Failures int           // Failures to tolerate before becoming unhealthy

	Callback func(context.Context) error // Callback to invoke for the check

	noJitter bool
}

type Check struct {
	mu       sync.RWMutex
	ok       bool
	last     time.Time
	reminded time.Time
	failing  int
	logger   *slog.Logger
	done     <-chan struct{}
	CheckConfig
}

func NewCheck(ctx context.Context, spec CheckConfig, logger *slog.Logger) *Check {
	if spec.Timeout == 0 {
		spec.Timeout = time.Minute
	}
	if spec.Interval == 0 {
		spec.Interval = time.Minute
	}
	if spec.Reminder == 0 {
		spec.Reminder = 5 * time.Minute
	}
	if logger == nil {
		logger = slog.Default()
	}
	done := make(chan struct{})
	c := &Check{
		CheckConfig: spec,
		logger:      logger,
		last:        time.Now(), // avoid an initial "stuck" state
		done:        done,
	}
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			c.runOnce(ctx)
			sleepJitter(ctx, c.Interval, c.noJitter)
		}
	}()
	return c
}

func sleepJitter(ctx context.Context, interval time.Duration, noJitter bool) {
	const (
		jitter = 0.05
		minK   = 1 - 3*jitter
		maxK   = 1 + 3*jitter
	)

	if !noJitter {
		k := 1 + rand.NormFloat64()*jitter
		if k < minK {
			k = minK
		} else if k > maxK {
			k = maxK
		}
		interval = time.Duration(float64(interval) * k)
	}
	ctx, cancel := context.WithTimeout(ctx, interval)
	<-ctx.Done()
	cancel()
}

func (c *Check) runOnce(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	err := c.Callback(ctx)
	c.mu.Lock()
	l := c.logger
	// defer sending log message until after lock is released
	if err == nil {
		if c.failing > 0 && !c.ok {
			defer l.Log(ctx, slog.LevelInfo,
				"check recovered to a healthy state",
				"health_check", c.Name,
				"state", "ok")
		}
		c.ok = true
		c.failing = 0
	} else {
		c.failing++
		if c.ok {
			if c.failing > c.Failures {
				// Was healthy, then exceeded the number of allowed failures.
				c.ok = false
				defer l.Log(ctx, slog.LevelError,
					"check has become unhealthy",
					"health_check", c.Name,
					"state", "error",
					"error", err)
			} else if time.Since(c.reminded) >= c.Reminder {
				// Haven't hit the limit yet but it's been failing long enough
				// that printing a message is a good idea.
				c.reminded = time.Now()
				defer l.Log(ctx, slog.LevelError,
					"check was unsuccessful",
					"health_check", c.Name,
					"state", "pending",
					"error", err)
			}
		} else if time.Since(c.reminded) >= c.Reminder {
			if c.reminded.IsZero() {
				// Checks start out unhealthy until proven otherwise.
				// If the first attempt fails, print it.
				defer l.Log(ctx, slog.LevelError,
					"initial check failed",
					"health_check", c.Name,
					"state", "error",
					"error", err)
			} else {
				// Unhealthy and still failing, print periodic reminders.
				defer l.Log(ctx, slog.LevelError,
					"check is still unhealthy",
					"health_check", c.Name,
					"state", "error",
					"error", err)
			}
			c.reminded = time.Now()
		}
	}
	c.last = time.Now()
	c.mu.Unlock()
}

func (c *Check) State() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case time.Since(c.last) > c.Interval+c.Timeout*2:
		return "stuck"
	case !c.ok:
		return "unhealthy"
	default:
		return ""
	}
}
