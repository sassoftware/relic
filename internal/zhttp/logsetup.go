package zhttp

import (
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"os"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/sassoftware/relic/v8/internal/logrotate"
	"github.com/sassoftware/relic/v8/internal/zhttp/internal"
)

// SetupLogging initializes zerolog with reasonable defaults
func SetupLogging(level string, options ...LogSetupOption) {
	// Make zerolog consistent with slog output.
	// It mostly already is, but be explicit about it.
	zerolog.LevelFieldName = slog.LevelKey
	zerolog.TimestampFieldName = slog.TimeKey
	zerolog.TimeFieldFormat = time.RFC3339Nano
	zerolog.MessageFieldName = slog.MessageKey // this one is different
	zerolog.DurationFieldInteger = true
	// parse options
	var lsc internal.LogSetupConfig
	for _, o := range options {
		if err := o(&lsc); err != nil {
			log.Fatal().Err(err).Msg("invalid logging configuration")
		}
	}
	// set logging level
	if level == "" {
		level = zerolog.LevelInfoValue
	}
	ll, err := zerolog.ParseLevel(level)
	if err != nil {
		log.Fatal().Err(err).Msg("invalid log_level")
	}
	zerolog.SetGlobalLevel(ll)
	if len(lsc.Writers) == 0 {
		lsc.Writers = []io.Writer{os.Stderr}
	}
	// write to each configured sink
	w := io.MultiWriter(lsc.Writers...)
	log.Logger = log.Logger.Output(w)
	var handler slog.Handler = slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: toSlogLevel(ll),
	})
	if !lsc.DisableTracing {
		log.Logger = log.Logger.Hook(zerolog.HookFunc(traceIDHook))
		handler = traceIDSlogHandler{handler: handler}
	}
	slog.SetDefault(slog.New(handler))
	// pass stdlib logger through
	stdlog.SetFlags(0)
	stdlog.SetOutput(log.Logger)
}

func toSlogLevel(level zerolog.Level) slog.Level {
	return slog.Level(level-1) * 4
}

type LogSetupOption = internal.LogSetupOption

// Write plain JSON to standard error. This is the default behavior, but this
// option allows its use alongside other sinks.
func WithDefault() LogSetupOption {
	return func(lsc *internal.LogSetupConfig) error {
		lsc.Writers = append(lsc.Writers, os.Stderr)
		return nil
	}
}

// Write pretty text to stderr
func WithConsole() LogSetupOption {
	return func(lsc *internal.LogSetupConfig) error {
		w := zerolog.ConsoleWriter{
			Out:        os.Stderr,
			TimeFormat: "15:04:05",
		}
		lsc.Writers = append(lsc.Writers, w)
		return nil
	}
}

// If logFile is set, write JSON to that file.
// Re-open the file if it gets renamed or recreated (e.g. by logrotate).
//
// If logFile is blank then write pretty text to stderr.
// If logFile is "-" then write plain JSON to stderr.
func WithLogFile(logFile string) LogSetupOption {
	switch logFile {
	case "":
		return WithConsole()
	case "-":
		return WithDefault()
	}
	return func(lsc *internal.LogSetupConfig) error {
		if logFile == "" {
			return nil
		}
		w, err := logrotate.NewWriter(logFile)
		if err != nil {
			return fmt.Errorf("opening log file: %w", err)
		}
		lsc.Writers = append(lsc.Writers, w)
		return nil
	}
}

// Disable addition of trace IDs to log lines (on by default)
func WithoutTraceID() LogSetupOption {
	return func(lsc *internal.LogSetupConfig) error {
		lsc.DisableTracing = true
		return nil
	}
}
