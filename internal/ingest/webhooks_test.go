package ingest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// TestWebhookDestination: the default client posts to public addresses
// only, unless the operator allows a network; a name is checked by the
// addresses it resolves to.
func TestWebhookDestination(t *testing.T) {
	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer hook.Close()
	byName := strings.Replace(hook.URL, "127.0.0.1", "localhost", 1)
	a := Alert{Rule: 1, State: "firing"}
	for _, u := range []string{hook.URL, byName} {
		err := (&Reporter{}).post(context.Background(), u+"/hook", a)
		if err == nil || !strings.Contains(err.Error(), "not a public address") {
			t.Errorf("%s: %v, want the destination refused", u, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d posts reached a loopback receiver", n)
	}
	if err := (&Reporter{WebhookAllow: loopbackNets(t)}).post(context.Background(), hook.URL+"/hook", a); err != nil {
		t.Fatalf("allowed loopback: %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("%d posts with loopback allowed, want 1", n)
	}
}

// loopbackNets allows the loopback receivers of the tests.
func loopbackNets(t *testing.T) []netip.Prefix {
	t.Helper()
	nets, err := ParseNets("127.0.0.0/8, ::1")
	if err != nil {
		t.Fatal(err)
	}
	return nets
}

// TestPublicAddr: the addresses a webhook may reach without the
// operator's leave.
func TestPublicAddr(t *testing.T) {
	for _, c := range []struct {
		addr   string
		public bool
	}{
		{"203.0.113.9", true}, {"8.8.8.8", true}, {"2001:4860:4860::8888", true},
		{"127.0.0.1", false}, {"::1", false}, {"0.0.0.0", false}, {"::", false},
		{"169.254.169.254", false}, {"fe80::1", false}, {"fd00:ec2::254", false},
		{"10.1.2.3", false}, {"172.16.0.1", false}, {"192.168.1.1", false}, {"fc00::1", false},
		{"100.100.100.200", false}, {"0.1.2.3", false}, {"192.0.0.192", false}, {"198.18.0.1", false},
		{"240.0.0.1", false}, {"255.255.255.255", false}, {"224.0.0.1", false}, {"ff02::1", false},
		{"64:ff9b::a9fe:a9fe", false}, {"2002:a9fe:a9fe::1", false}, {"fec0::1", false},
	} {
		if got := publicAddr(netip.MustParseAddr(c.addr)); got != c.public {
			t.Errorf("%s: public %v, want %v", c.addr, got, c.public)
		}
	}
	// A dialed address is unmapped, and a zone does not hide it.
	for _, address := range []string{"[::ffff:127.0.0.1]:80", "[fe80::1%lo0]:80", "[::ffff:169.254.169.254]:80"} {
		if err := checkDestination(address, nil); !errors.Is(err, errDestination) {
			t.Errorf("%s: %v, want refused", address, err)
		}
	}
	nets, err := ParseNets("10.0.0.0/8,192.168.1.7")
	if err != nil {
		t.Fatal(err)
	}
	for address, ok := range map[string]bool{"10.9.8.7:443": true, "[::ffff:10.9.8.7]:443": true, "192.168.1.7:80": true,
		"192.168.1.8:80": false, "127.0.0.1:80": false} {
		if err := checkDestination(address, nets); (err == nil) != ok {
			t.Errorf("%s with %v: %v, want allowed %v", address, nets, err, ok)
		}
	}
	for _, bad := range []string{"10.0.0.0/33", "nope", "::ffff:10.0.0.0/104", "fe80::1%lo0"} {
		if _, err := ParseNets(bad); err == nil {
			t.Errorf("ParseNets(%q) accepted", bad)
		}
	}
}
