package runtime

import (
	"context"
	"strings"
	"testing"
)

func TestValidateAddressPool(t *testing.T) {
	if _, err := ValidateAddressPool("10.244.0.0/16", 24); err != nil {
		t.Fatalf("expected default pool 10.244.0.0/16 size 24 to pass, got: %v", err)
	}
	if _, err := ValidateAddressPool("192.168.240.0/20", 24); err != nil {
		t.Fatalf("expected private pool 192.168.240.0/20 size 24 to pass, got: %v", err)
	}

	cases := []struct {
		name string
		base string
		size int
	}{
		{"empty", "", 24},
		{"default docker0 exact", "172.17.0.0/16", 24},
		{"overlaps docker0 subset", "172.17.10.0/24", 24},
		{"overlaps docker0 superset", "172.16.0.0/12", 24},
		{"public range", "8.8.8.0/24", 24},
		{"non-canonical host bits", "10.244.0.1/16", 24},
		{"size smaller than prefix", "10.244.0.0/24", 16},
		{"size too narrow", "10.244.0.0/24", 30},
		{"ipv6", "fd00::/48", 64},
		{"newline injection", "10.244.0.0/16\n", 24},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateAddressPool(tc.base, tc.size); err == nil {
				t.Fatalf("expected ValidateAddressPool(%q, %d) to fail", tc.base, tc.size)
			}
		})
	}
}

func TestParseProcNetRouteAndConflicts(t *testing.T) {
	// Little-endian hex: 0000F40A = 10.244.0.0, 0000FFFF = 255.255.0.0
	// Little-endian hex: 000011AC = 172.17.0.0, 0000FFFF = 255.255.0.0
	sample := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0",
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",
		"eth1\t0000F40A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",
	}, "\n") + "\n"

	routes, err := ParseProcNetRoute([]byte(sample))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(routes) != 2 {
		t.Fatalf("expected 2 non-default routes, got %d: %+v", len(routes), routes)
	}

	cfg := testConfig(t)
	cfg.DockerAddressPoolBase = "10.244.0.0/16"
	cfg.DockerAddressPoolSize = 24
	probe := baseProbeForConfig(cfg)
	probe.files["/proc/net/route"] = []byte(sample)
	setupFakes(t, &fakeRunner{}, probe)

	if _, err := CheckNetworkConflicts(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "10.244.0.0/16") {
		t.Fatalf("expected route conflict error on 10.244.0.0/16, got: %v", err)
	}

	// Non-overlapping pool succeeds and notes host docker0 avoidance.
	cfg.DockerAddressPoolBase = "10.245.0.0/16"
	summary, err := CheckNetworkConflicts(context.Background(), cfg)
	if err != nil {
		t.Fatalf("expected non-overlapping pool 10.245.0.0/16 to pass, got: %v", err)
	}
	if !strings.Contains(summary, "bridge=none") || !strings.Contains(summary, "docker0") {
		t.Fatalf("unexpected conflict check summary: %q", summary)
	}
}

func TestCheckNetworkConflictsDetectsIPAddrOverlap(t *testing.T) {
	cfg := testConfig(t)
	cfg.DockerAddressPoolBase = "10.244.0.0/16"
	cfg.DockerAddressPoolSize = 24
	probe := baseProbeForConfig(cfg)
	runner := &fakeRunner{
		fn: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
			if strings.HasSuffix(name, "/ip") {
				return []byte("2: cni0    inet 10.244.1.1/24 brd 10.244.1.255 scope global cni0\n"), nil
			}
			return nil, nil
		},
	}
	setupFakes(t, runner, probe)

	if _, err := CheckNetworkConflicts(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "interface address") {
		t.Fatalf("expected interface address conflict error, got: %v", err)
	}
}
