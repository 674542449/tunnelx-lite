package systemproxy

import (
	"net"
	"strconv"
	"strings"
)

type darwinProxyEndpoint struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server,omitempty"`
	Port    int    `json:"port,omitempty"`
}

func (e darwinProxyEndpoint) Addr() string {
	if e.Server == "" || e.Port <= 0 {
		return ""
	}
	return net.JoinHostPort(e.Server, strconv.Itoa(e.Port))
}

type darwinAutoProxy struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"`
}

func parseNetworkServices(out string) []string {
	var services []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "An asterisk (*)") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services
}

func parseDefaultInterface(out string) string {
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return ""
}

func parseHardwarePortService(out, dev string) string {
	dev = strings.TrimSpace(dev)
	if dev == "" {
		return ""
	}
	var currentPort string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			currentPort = ""
			continue
		}
		if strings.HasPrefix(line, "Hardware Port:") {
			currentPort = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
			continue
		}
		if strings.HasPrefix(line, "Device:") {
			curDev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if curDev == dev && currentPort != "" {
				return currentPort
			}
		}
	}
	return ""
}

func parseServiceHasIP(out string) bool {
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "IP address:") || strings.HasPrefix(line, "IPv6 IP address:") {
			_, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			if val == "" || strings.EqualFold(val, "none") || strings.EqualFold(val, "(null)") {
				continue
			}
			if net.ParseIP(val) != nil {
				return true
			}
		}
	}
	return false
}

func parseProxyState(out string) darwinProxyEndpoint {
	var ep darwinProxyEndpoint
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Enabled":
			ep.Enabled = strings.EqualFold(v, "yes") || v == "1" || strings.EqualFold(v, "true")
		case "Server":
			if !strings.EqualFold(v, "(null)") && !strings.EqualFold(v, "none") {
				ep.Server = v
			}
		case "Port":
			if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
				ep.Port = p
			}
		}
	}
	return ep
}

func parseAutoProxyState(out string) darwinAutoProxy {
	var ap darwinAutoProxy
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Enabled":
			ap.Enabled = strings.EqualFold(v, "yes") || v == "1" || strings.EqualFold(v, "true")
		case "URL":
			if !strings.EqualFold(v, "(null)") && !strings.EqualFold(v, "none") {
				ap.URL = v
			}
		}
	}
	return ap
}

func parseBypassDomains(out string) []string {
	var domains []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "There aren't any bypass domains") {
			continue
		}
		domains = append(domains, line)
	}
	return domains
}
