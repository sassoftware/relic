//go:build go1.25

package zhttp

import (
	"bytes"
	"io"
	stdlog "log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jimschubert/stripansi"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLogSetup(t *testing.T) {
	t.Setenv("TZ", "UTC")
	d := t.TempDir()
	logFile := filepath.Join(d, "test.log")
	// use synctest to mock time.Now
	synctest.Test(t, func(t *testing.T) {
		SetupLogging("info", WithLogFile(logFile))
		time.Sleep(time.Nanosecond)
		log.Debug().Str("foo", "bar").Msg("a debug message from zerolog")
		time.Sleep(time.Nanosecond)
		log.Info().Str("foo", "bar").Msg("an info message from zerolog")
		time.Sleep(time.Nanosecond)
		slog.Debug("a debug message from slog", "foo", "bar")
		time.Sleep(time.Nanosecond)
		slog.Info("an info message from slog", "foo", "bar")
		time.Sleep(time.Nanosecond)
		stdlog.Println("a message from stdlog")

		// replace the test logger so it's not still holding an orphaned file
		SetupLogging("", WithDefault())
	})

	blob, err := os.ReadFile(logFile)
	require.NoError(t, err)
	expected := linesToJSONArray([]byte(`
{"time":"2000-01-01T00:00:00.000000002Z","level":"info","msg":"an info message from zerolog","foo":"bar"}
{"time":"2000-01-01T00:00:00.000000004Z","level":"INFO","msg":"an info message from slog","foo":"bar"}
{"time":"2000-01-01T00:00:00.000000005Z","msg":"a message from stdlog"}
`))
	if !assert.JSONEq(t, expected, linesToJSONArray(blob)) {
		t.Log("Actual text:\n", string(blob))
	}
}

func linesToJSONArray(lines []byte) string {
	var b strings.Builder
	b.WriteByte('[')
	lines = bytes.TrimSpace(lines)
	for _, c := range lines {
		if c == '\n' {
			b.WriteByte(',')
		} else {
			b.WriteByte(c)
		}
	}
	b.WriteByte(']')
	return b.String()
}

func TestLogSetupConsole(t *testing.T) {
	t.Setenv("TZ", "UTC")
	d := t.TempDir()
	f, err := os.Create(filepath.Join(d, "stderr.out"))
	require.NoError(t, err)
	origStderr := os.Stderr
	defer func() {
		os.Stderr = origStderr
		f.Close()
	}()
	os.Stderr = f

	// use synctest to mock time.Now
	synctest.Test(t, func(t *testing.T) {
		SetupLogging("debug", WithConsole())
		time.Sleep(time.Nanosecond)
		log.Debug().Str("foo", "bar").Msg("a debug message from zerolog")
		time.Sleep(time.Nanosecond)
		log.Info().Str("foo", "bar").Msg("an info message from zerolog")
		time.Sleep(time.Nanosecond)
		slog.Debug("a debug message from slog", "foo", "bar")
		time.Sleep(time.Nanosecond)
		slog.Info("an info message from slog", "foo", "bar")
		time.Sleep(time.Nanosecond)
		stdlog.Println("a message from stdlog")

		// replace the test logger so it's not still holding an orphaned file
		SetupLogging("", WithDefault())
	})

	_, err = f.Seek(0, 0)
	require.NoError(t, err)
	blob, err := io.ReadAll(f)
	require.NoError(t, err)
	blob = stripansi.Bytes(blob) // remove color codes
	expected := `00:00:00 DBG a debug message from zerolog foo=bar
00:00:00 INF an info message from zerolog foo=bar
00:00:00 DBG a debug message from slog foo=bar
00:00:00 INF an info message from slog foo=bar
00:00:00 ??? a message from stdlog
`
	assert.Equal(t, expected, string(blob))
}

func TestSlogLevel(t *testing.T) {
	assert.Equal(t, slog.LevelDebug, toSlogLevel(zerolog.DebugLevel))
	assert.Equal(t, slog.LevelInfo, toSlogLevel(zerolog.InfoLevel))
	assert.Equal(t, slog.LevelWarn, toSlogLevel(zerolog.WarnLevel))
	assert.Equal(t, slog.LevelError, toSlogLevel(zerolog.ErrorLevel))
}
