package engine

import "go.opentelemetry.io/otel/attribute"

func telemetryAttr(key, value string) attribute.KeyValue {
	return attribute.String(key, value)
}
