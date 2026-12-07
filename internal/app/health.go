package app

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/674542449/tunnelx-lite/internal/client"
	"io"
	"runtime"
	"time"
)

func probeHealth(ctx context.Context, m *client.Mux) string {
	if m.IsWarp() {
		if _, err := m.CheckWarpHealth(ctx); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return "timeout"
			}
			return "network_or_tls"
		}
		return ""
	}
	if m.IsVLESS() {
		if _, err := m.ProbeVLESS(ctx); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return "timeout"
			}
			return "network_or_tls"
		}
		return ""
	}
	r, err := m.PublicGET(ctx)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "timeout"
		}
		return "network_or_tls"
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "http_status"
	}
	if !m.LastECH.Load() {
		return "ech_rejected"
	}
	if _, err = io.Copy(io.Discard, io.LimitReader(r.Body, 8192)); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "timeout"
		}
		return "response_read"
	}
	return ""
}
func (e *Engine) applyHealth(m *client.Mux, checked int64, kind string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.mux != m {
		return
	}
	e.health.CheckedAt = checked
	e.health.ErrorKind = kind
	if kind == "" {
		e.health.LastSuccess = checked
		e.health.ConsecutiveFailures = 0
		e.stage = "connected"
	} else {
		e.health.ConsecutiveFailures++
		e.stage = "degraded"
	}
}

func updateLayer(layer *HealthLayer, checked int64, kind string) {
	layer.CheckedAt = checked
	layer.ErrorKind = kind
	if kind == "" {
		layer.LastSuccess = checked
		layer.Failures = 0
	} else {
		layer.Failures++
	}
}
func (e *Engine) applyLayers(m *client.Mux, checked int64, kinds [3]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.mux != m {
		return
	}
	updateLayer(&e.health.Gateway, checked, kinds[0])
	updateLayer(&e.health.DNS, checked, kinds[1])
	updateLayer(&e.health.Egress, checked, kinds[2])
	e.health.CheckedAt = checked
	e.health.ErrorKind = ""
	for i, kind := range kinds {
		if kind != "" {
			e.health.ErrorKind = []string{"gateway_unavailable", "dns_unavailable", "egress_unavailable"}[i]
			break
		}
	}
	if e.health.ErrorKind == "" {
		e.health.LastSuccess = checked
		e.health.ConsecutiveFailures = 0
		e.stage = "connected"
	} else {
		e.health.ConsecutiveFailures++
		e.stage = "degraded"
	}
	if e.logger != nil {
		e.logger.Record("network_health", map[string]any{"scope": "client", "gateway": kinds[0], "dns": kinds[1], "egress": kinds[2]})
	}
}

func nextHealthInterval(base time.Duration, consecutiveFailures int) time.Duration {
	if base <= 0 {
		base = 30 * time.Second
	}
	switch {
	case consecutiveFailures <= 1:
		return base
	case consecutiveFailures == 2:
		return base * 3 / 2
	default:
		return base * 2
	}
}

// Health checks only prove reachability of this TLS/ECH gateway endpoint.
// They deliberately make no claim about every possible upstream destination.
func (e *Engine) startHealth(ctx context.Context, m *client.Mux) <-chan struct{} {
	done := make(chan struct{})
	interval, timeout := e.healthInterval, e.healthTimeout
	p := e.proxy
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		first := true
		currentInterval := interval
		consecutiveFailures := 0
		layerFailures := false
		healthyCycle := 0
		var lastDNSKind, lastEgressKind string
		for {
			if !first || p == nil {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
			isFirst := first
			first = false
			if p != nil {
				probeBase := client.WithHealthProbeScope(ctx)
				gwCtx, gwCancel := context.WithTimeout(probeBase, timeout)
				gwKind := probeHealth(gwCtx, m)
				gwCancel()
				if ctx.Err() != nil {
					return
				}
				var kinds [3]string
				kinds[0] = gwKind
				if gwKind != "" {
					// 网关本身不可达时跳过 DNS/出口探活，避免在受限阶段向服务器发送多余握手请求。
					kinds[1] = "gateway_unavailable"
					kinds[2] = "gateway_unavailable"
				} else {
					needLayerCheck := isFirst || layerFailures || healthyCycle%2 == 0
					if needLayerCheck {
						layerCtx, layerCancel := context.WithTimeout(probeBase, 7*time.Second)
						results := make(chan struct {
							index int
							kind  string
						}, 2)
						for idx, fn := range []func(context.Context) string{p.CheckDNS, p.CheckEgress} {
							go func(idx int, fn func(context.Context) string) {
								results <- struct {
									index int
									kind  string
								}{idx, fn(layerCtx)}
							}(idx, fn)
						}
						for i := 0; i < 2; i++ {
							r := <-results
							if r.index == 0 {
								lastDNSKind = r.kind
							} else {
								lastEgressKind = r.kind
							}
						}
						layerCancel()
						if ctx.Err() != nil {
							return
						}
					}
					kinds[1] = lastDNSKind
					kinds[2] = lastEgressKind
				}
				e.applyLayers(m, time.Now().Unix(), kinds)
				nowDegraded := kinds[0] != "" || kinds[1] != "" || kinds[2] != ""
				layerFailures = kinds[1] != "" || kinds[2] != ""
				if nowDegraded {
					consecutiveFailures++
					healthyCycle = 0
				} else {
					consecutiveFailures = 0
					healthyCycle++
				}
				if targetInterval := nextHealthInterval(interval, consecutiveFailures); targetInterval != currentInterval {
					currentInterval = targetInterval
					ticker.Reset(currentInterval)
				}
				continue
			}
			check, cancel := context.WithTimeout(client.WithHealthProbeScope(ctx), timeout)
			kind := probeHealth(check, m)
			cancel()
			if ctx.Err() != nil {
				return
			}
			e.applyHealth(m, time.Now().Unix(), kind)
			if kind != "" {
				consecutiveFailures++
			} else {
				consecutiveFailures = 0
			}
			if targetInterval := nextHealthInterval(interval, consecutiveFailures); targetInterval != currentInterval {
				currentInterval = targetInterval
				ticker.Reset(currentInterval)
			}
		}
	}()
	return done
}
func safeStage(s string) string {
	switch s {
	case "disconnected", "restoring_proxy", "fetching_profile", "verifying_tls", "authenticating", "starting_proxy", "checking_tun_network", "starting_tun", "reconnecting", "connected", "degraded", "cancelling":
		return s
	}
	return "unknown"
}
func safeHealthKind(s string) string {
	switch s {
	case "", "timeout", "network_or_tls", "http_status", "ech_rejected", "response_read", "gateway_unavailable", "dns_unavailable", "egress_unavailable", "dns_resolution", "dns_no_address", "egress_https":
		return s
	}
	return "unknown"
}
func (e *Engine) DiagnosticsReport() (string, error) {
	s := e.Status()
	health := s["health"].(Health)
	health.ErrorKind = safeHealthKind(health.ErrorKind)
	health.Gateway.ErrorKind = safeHealthKind(health.Gateway.ErrorKind)
	health.DNS.ErrorKind = safeHealthKind(health.DNS.ErrorKind)
	health.Egress.ErrorKind = safeHealthKind(health.Egress.ErrorKind)
	report := map[string]any{"report_version": 1, "client_version": Version, "platform": runtime.GOOS, "generated_at": time.Now().UTC().Format(time.RFC3339), "transport": "tcp", "connection_state": s["connection_state"], "connection_stage": safeStage(s["connection_stage"].(string)), "health": health, "health_scope": "gateway_tls_ech_only", "system_proxy_saved": s["system_proxy"], "redaction": "Keys, server addresses, paths and browsing history are excluded."}
	report["transport_preference"] = s["transport_preference"]
	report["proxy_mode"] = s["preferences"].(Preferences).ProxyMode
	report["tun_enabled"] = s["tun_enabled"]
	report["tun_active"] = s["tun_active"]
	report["dns_override"] = s["dns_override"]
	for _, key := range []string{"upload", "download", "active", "h2_streams", "connected_at", "ech", "transport"} {
		if v, ok := s[key]; ok {
			report[key] = v
		}
	}
	report["health_scope"] = "gateway_dns_https_probes"
	report["recovering"] = s["recovering"]
	report["recovery_attempt"] = s["recovery_attempt"]
	if logging, ok := s["logging"].(map[string]any); ok {
		counts := map[string]any{}
		for _, key := range []string{"enabled", "written_events", "dropped_events", "io_errors", "max_file_bytes", "max_files"} {
			if v, ok := logging[key]; ok {
				counts[key] = v
			}
		}
		report["logging"] = counts
	}
	b, err := json.MarshalIndent(report, "", "  ")
	return string(b) + "\n", err
}
