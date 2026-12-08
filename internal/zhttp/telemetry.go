package zhttp

import (
	"context"
	"log/slog"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace"
)

func traceIDHook(e *zerolog.Event, level zerolog.Level, message string) {
	if sc := trace.SpanContextFromContext(e.GetCtx()); sc.IsValid() {
		e.Stringer("trace_id", sc.TraceID()).
			Stringer("span_id", sc.SpanID())
	}
}

type traceIDSlogHandler struct {
	handler slog.Handler
}

func (h traceIDSlogHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	return h.handler.Handle(ctx, r)
}

func (h traceIDSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDSlogHandler{handler: h.handler.WithAttrs(attrs)}
}

func (h traceIDSlogHandler) WithGroup(name string) slog.Handler {
	return traceIDSlogHandler{handler: h.handler.WithGroup(name)}
}

func (h traceIDSlogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.handler.Enabled(ctx, level)
}
