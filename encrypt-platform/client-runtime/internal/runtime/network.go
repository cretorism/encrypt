package runtime

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"encrypt-platform/client-runtime/internal/config"
)

// ErrNetworkPreflightIncomplete indicates host route or IPv4 interface inspection
// could not be completed, so conflict-free status cannot be guaranteed.
var ErrNetworkPreflightIncomplete = errors.New("network preflight incomplete")

var (
	rfc1918Blocks = mustParseCIDRs([]string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	})
	defaultHostDockerBridge = mustParseCIDR("172.17.0.0/16")
)

func mustParseCIDR(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

func mustParseCIDRs(cidrs []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, mustParseCIDR(c))
	}
	return out
}

// EffectiveDockerAddressPool returns the configured Docker Compose address pool base and subnet size.
func EffectiveDockerAddressPool(cfg *config.Config) (string, int) {
	base := config.DefaultDockerAddressPoolBase
	size := config.DefaultDockerAddressPoolSize
	if cfg != nil {
		if strings.TrimSpace(cfg.DockerAddressPoolBase) != "" {
			base = strings.TrimSpace(cfg.DockerAddressPoolBase)
		}
		if cfg.DockerAddressPoolSize != 0 {
			size = cfg.DockerAddressPoolSize
		}
	}
	return base, size
}

// CIDROverlaps reports whether two IPv4 CIDR networks share any addresses.
func CIDROverlaps(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return false
	}
	aIP := a.IP.To4()
	bIP := b.IP.To4()
	if aIP == nil || bIP == nil {
		return false
	}
	aNorm := &net.IPNet{IP: aIP, Mask: a.Mask}
	bNorm := &net.IPNet{IP: bIP, Mask: b.Mask}
	return aNorm.Contains(bIP) || bNorm.Contains(aIP)
}

func isRFC1918Contained(candidate *net.IPNet) bool {
	cIP := candidate.IP.To4()
	if cIP == nil {
		return false
	}
	cOnes, cBits := candidate.Mask.Size()
	if cBits != 32 {
		return false
	}
	for _, block := range rfc1918Blocks {
		bOnes, _ := block.Mask.Size()
		if block.Contains(cIP) && cOnes >= bOnes {
			return true
		}
	}
	return false
}

// ValidateAddressPool verifies base/size form a safe, canonical private IPv4 CIDR pool
// that cannot collide with the standard host docker0 subnet (172.17.0.0/16).
func ValidateAddressPool(base string, size int) (*net.IPNet, error) {
	if base == "" {
		return nil, fmt.Errorf("docker_address_pool_base must not be empty")
	}
	for _, r := range base {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("docker_address_pool_base contains control characters: %q", base)
		}
	}
	if strings.ContainsAny(base, " \t\"'#\\,;") {
		return nil, fmt.Errorf("docker_address_pool_base contains disallowed characters: %q", base)
	}
	ip, ipNet, err := net.ParseCIDR(base)
	if err != nil {
		return nil, fmt.Errorf("invalid docker_address_pool_base %q: %w", base, err)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("docker_address_pool_base must be an IPv4 CIDR: %q", base)
	}
	if !ip4.Equal(ipNet.IP.To4()) {
		return nil, fmt.Errorf("docker_address_pool_base must be a canonical network address (got %q, expected %q)", base, ipNet.String())
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 8 || ones > 28 {
		return nil, fmt.Errorf("docker_address_pool_base prefix length must be between /8 and /28 (got %q)", base)
	}
	if size < ones || size > 28 {
		return nil, fmt.Errorf("docker_address_pool_size must be between %d and 28 (got %d)", ones, size)
	}
	if !isRFC1918Contained(ipNet) {
		return nil, fmt.Errorf("docker_address_pool_base %q must fall within RFC1918 private space (10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16)", base)
	}
	if CIDROverlaps(ipNet, defaultHostDockerBridge) {
		return nil, fmt.Errorf("refusing docker_address_pool_base %q because it overlaps default host docker0 subnet %s", base, defaultHostDockerBridge.String())
	}
	return ipNet, nil
}

// ParseProcNetRoute parses IPv4 routes from Linux /proc/net/route, ignoring the default 0.0.0.0/0 route.
// It returns an error if the content is empty or missing the expected /proc/net/route header.
func ParseProcNetRoute(raw []byte) ([]*net.IPNet, error) {
	lines := strings.Split(string(raw), "\n")
	headerSeen := false
	routes := make([]*net.IPNet, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !headerSeen {
			fields := strings.Fields(line)
			if len(fields) < 8 || fields[0] != "Iface" {
				return nil, fmt.Errorf("unexpected /proc/net/route header: %q", line)
			}
			headerSeen = true
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		destBytes, err := hex.DecodeString(fields[1])
		if err != nil || len(destBytes) != 4 {
			continue
		}
		maskBytes, err := hex.DecodeString(fields[7])
		if err != nil || len(maskBytes) != 4 {
			continue
		}
		destLE := binary.LittleEndian.Uint32(destBytes)
		maskLE := binary.LittleEndian.Uint32(maskBytes)
		if destLE == 0 && maskLE == 0 {
			continue
		}
		var ip net.IP = make([]byte, 4)
		var mask net.IPMask = make([]byte, 4)
		binary.BigEndian.PutUint32(ip, destLE)
		binary.BigEndian.PutUint32(mask, maskLE)
		ones, bits := mask.Size()
		if bits != 32 || (ones == 0 && maskLE != 0) {
			continue
		}
		routes = append(routes, &net.IPNet{IP: ip.Mask(mask), Mask: mask})
	}
	if !headerSeen {
		return nil, errors.New("/proc/net/route is empty")
	}
	return routes, nil
}

// ParseIPAddrCIDRs extracts IPv4 CIDRs from `ip -4 -o addr show` output.
func ParseIPAddrCIDRs(out string) ([]*net.IPNet, error) {
	var cidrs []*net.IPNet
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] != "inet" {
				continue
			}
			_, ipNet, err := net.ParseCIDR(fields[i+1])
			if err != nil || ipNet.IP.To4() == nil {
				continue
			}
			cidrs = append(cidrs, ipNet)
		}
	}
	return cidrs, nil
}

// ParseRouteInterfaces extracts interface names from /proc/net/route for diagnostic reporting.
func ParseRouteInterfaces(raw []byte) []string {
	seen := make(map[string]struct{})
	var ifaces []string
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		name := fields[0]
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			ifaces = append(ifaces, name)
		}
	}
	return ifaces
}

// CheckNetworkConflicts validates the configured isolated Docker address pool against
// kernel routes (/proc/net/route) and active IPv4 interface addresses (`ip -4 -o addr show`)
// without ever connecting to or modifying the host Docker daemon.
// Both inspections must succeed; missing/unreadable route data or a missing/failing `ip`
// command fails safely with ErrNetworkPreflightIncomplete instead of reporting no conflicts.
func CheckNetworkConflicts(ctx context.Context, cfg *config.Config) (string, error) {
	base, size := EffectiveDockerAddressPool(cfg)
	pool, err := ValidateAddressPool(base, size)
	if err != nil {
		return "", err
	}

	rawRoutes, rErr := ActiveProbe.ReadFile("/proc/net/route")
	if rErr != nil {
		return "", fmt.Errorf("%w: unable to read /proc/net/route: %v", ErrNetworkPreflightIncomplete, rErr)
	}
	routes, pErr := ParseProcNetRoute(rawRoutes)
	if pErr != nil {
		return "", fmt.Errorf("%w: %v", ErrNetworkPreflightIncomplete, pErr)
	}
	for _, rt := range routes {
		if CIDROverlaps(pool, rt) {
			return "", fmt.Errorf("configured isolated Docker address pool %s conflicts with existing host route %s", pool.String(), rt.String())
		}
	}

	var notes []string
	for _, iface := range ParseRouteInterfaces(rawRoutes) {
		if iface == "docker0" {
			notes = append(notes, "host docker0 detected (avoided via bridge=none)")
			break
		}
	}

	ipBin, bErr := ActiveProbe.ResolveBinary("ip")
	if bErr != nil {
		return "", fmt.Errorf("%w: required binary 'ip' not found for interface conflict check: %v", ErrNetworkPreflightIncomplete, bErr)
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	out, runErr := ActiveRunner.Run(cmdCtx, nil, ipBin, "-4", "-o", "addr", "show")
	cancel()
	if runErr != nil {
		return "", fmt.Errorf("%w: failed to run '%s -4 -o addr show': %v", ErrNetworkPreflightIncomplete, ipBin, runErr)
	}
	cidrs, _ := ParseIPAddrCIDRs(string(out))
	if len(cidrs) == 0 {
		return "", fmt.Errorf("%w: '%s -4 -o addr show' returned no parseable IPv4 interface addresses", ErrNetworkPreflightIncomplete, ipBin)
	}
	for _, existing := range cidrs {
		if CIDROverlaps(pool, existing) {
			return "", fmt.Errorf("configured isolated Docker address pool %s conflicts with existing host interface address %s", pool.String(), existing.String())
		}
	}

	summary := fmt.Sprintf("bridge=none pool=%s (/%d subnets), no host route/interface conflicts", pool.String(), size)
	if len(notes) > 0 {
		summary += "; " + strings.Join(notes, ", ")
	}
	return summary, nil
}
