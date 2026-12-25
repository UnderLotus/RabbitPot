package archetype

import (
	"math/rand"
	"strings"
	"testing"
)

func TestCatalogCompletenessAndOUIs(t *testing.T) {
	all := All()
	if len(all) != 8 {
		t.Fatalf("expected 8 archetypes, got %d", len(all))
	}

	required := []string{
		IDSynologyNAS, IDQNAPNAS, IDLinuxServer, IDWindowsPC,
		IDIPCamera, IDAndroidTV, IDHomeRouter, IDRaspberryPi,
	}
	for _, id := range required {
		spec, ok := Get(id)
		if !ok {
			t.Fatalf("missing required archetype %q", id)
		}
		if len(spec.OUIs) == 0 {
			t.Fatalf("archetype %q has no OUIs", id)
		}
		for _, oui := range spec.OUIs {
			if err := ValidateOUI(oui); err != nil {
				t.Fatalf("archetype %q invalid OUI %q: %v", id, oui, err)
			}
		}
	}

	// Explicitly excluded device types must not exist.
	for _, forbidden := range []string{"office-printer", "printer", "apple-tv", "iphone", "ios", "macbook"} {
		if _, ok := Get(forbidden); ok {
			t.Fatalf("forbidden archetype %q must not be present", forbidden)
		}
	}
}

func TestValidateOUIRejectsLocallyAdministered(t *testing.T) {
	for _, bad := range []string{"02:11:22", "06:aa:bb", "01:00:5e", "ff:ff:ff", "00:11"} {
		if err := ValidateOUI(bad); err == nil {
			t.Fatalf("expected ValidateOUI(%q) to fail", bad)
		}
	}
}

func TestGenerateMACAndMatchVendor(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	mac, err := GenerateMAC(rng, "00:11:32")
	if err != nil {
		t.Fatalf("GenerateMAC failed: %v", err)
	}
	if !strings.HasPrefix(mac, "00:11:32:") || len(mac) != 17 {
		t.Fatalf("unexpected MAC %q", mac)
	}
	if got := MatchVendorOUI(mac); got != IDSynologyNAS {
		t.Fatalf("MatchVendorOUI(%q) = %q, want %q", mac, got, IDSynologyNAS)
	}
	if got := MatchVendorOUI("24:5e:be:11:22:33"); got != IDQNAPNAS {
		t.Fatalf("MatchVendorOUI QNAP = %q, want %q", got, IDQNAPNAS)
	}
}
