package archetype

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"

	"github.com/underlotus/rabbitpot/internal/config"
)

const (
	IDSynologyNAS = "synology-nas"
	IDQNAPNAS     = "qnap-nas"
	IDLinuxServer = "linux-server"
	IDWindowsPC   = "windows-pc"
	IDIPCamera    = "ip-camera"
	IDAndroidTV   = "android-tv"
	IDHomeRouter  = "home-router"
	IDRaspberryPi = "raspberry-pi"
)

type OSProfile struct {
	Firmware     string
	SSHBanner    string
	ServerHeader string
}

type Spec struct {
	ID             string
	Group          string
	Hostnames      []string
	OUIs           []string
	OSProfiles     []OSProfile
	SSHBanners     []string
	Firmwares      []string
	Locations      []string
	HTTPTitles     []string
	ServerHeaders  []string
	Template       string
	LoginAction    string
	BaseServices   []config.Service
	OptionalCanary *config.Service
	AltHTTPPort    int
}

var catalog = []Spec{
	{
		ID:            IDSynologyNAS,
		Group:         "nas",
		Hostnames:     []string{"ds-backup", "nas-archive", "storage02", "ds-media", "nas-vault", "ds-node02"},
		OUIs:          []string{"00:11:32", "90:09:D0"},
		SSHBanners:    []string{"SSH-2.0-OpenSSH_8.2p1", "SSH-2.0-OpenSSH_8.4p1"},
		Firmwares:     []string{"DSM 7.2.1-69057 Update 5", "DSM 7.2.2-72806", "DSM 7.1.1-42962 Update 6"},
		Locations:     []string{"Rack-A", "Study", "Home-LAN", "Storage"},
		HTTPTitles:    []string{"%s - Synology DiskStation", "%s - DiskStation Manager"},
		ServerHeaders: []string{"nginx"},
		Template:      "synology.html",
		LoginAction:   "/webman/login.cgi",
		BaseServices: []config.Service{
			{Name: "http", Port: 5000, Label: "http"},
			{Name: "https", Port: 5001, Label: "https"},
			{Name: "ssh", Port: 22, Label: "ssh"},
		},
		OptionalCanary: &config.Service{Name: "tcp-canary", Port: 445, Label: "smb"},
	},
	{
		ID:            IDQNAPNAS,
		Group:         "nas",
		Hostnames:     []string{"qnap-backup", "nas-media", "ts-storage", "qnap-vault", "ts-253d", "nas-sync"},
		OUIs:          []string{"24:5E:BE", "E8:43:B6", "00:08:9B"},
		SSHBanners:    []string{"SSH-2.0-OpenSSH_8.4p1", "SSH-2.0-OpenSSH_8.9p1"},
		Firmwares:     []string{"QTS 5.1.7.2770", "QTS 5.1.8.2823", "QTS 5.2.0.2860"},
		Locations:     []string{"Media-Closet", "Study", "Home-LAN", "Backup"},
		HTTPTitles:    []string{"%s - QTS", "%s - NAS Portal"},
		ServerHeaders: []string{"http server 1.0"},
		Template:      "qnap.html",
		LoginAction:   "/cgi-bin/authLogin.cgi",
		BaseServices: []config.Service{
			{Name: "http", Port: 8080, Label: "http"},
			{Name: "https", Port: 443, Label: "https"},
			{Name: "ssh", Port: 22, Label: "ssh"},
		},
		OptionalCanary: &config.Service{Name: "tcp-canary", Port: 445, Label: "smb"},
	},
	{
		ID:        IDLinuxServer,
		Group:     "server",
		Hostnames: []string{"build-01", "lab-node", "docker-host", "srv-worker", "dev-box", "ops-node"},
		OUIs:      []string{"00:1B:21", "A0:36:9F", "68:05:CA", "00:25:90"},
		OSProfiles: []OSProfile{
			{Firmware: "Ubuntu 22.04.4 LTS", SSHBanner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", ServerHeader: "nginx/1.18.0 (Ubuntu)"},
			{Firmware: "Debian 12.6", SSHBanner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", ServerHeader: "nginx/1.22.1"},
			{Firmware: "Ubuntu 24.04.1 LTS", SSHBanner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", ServerHeader: "nginx/1.24.0 (Ubuntu)"},
		},
		Locations:   []string{"HomeLab", "Rack-B", "Study", "Utility"},
		HTTPTitles:  []string{"%s - Admin Console", "%s - Host Portal"},
		Template:    "linux.html",
		LoginAction: "/login",
		BaseServices: []config.Service{
			{Name: "ssh", Port: 22, Label: "ssh"},
			{Name: "http", Port: 80, Label: "http"},
		},
		AltHTTPPort: 8080,
	},
	{
		ID:        IDWindowsPC,
		Group:     "workstation",
		Hostnames: []string{"desktop-win11", "office-pc", "workstation", "study-pc", "win-desk02", "home-pc"},
		OUIs:      []string{"D8:9E:F3", "18:66:DA", "F4:8E:38", "3C:97:0E", "FC:AA:14"},
		Firmwares: []string{"Windows 11 Pro 23H2", "Windows 10 Pro 22H2"},
		Locations: []string{"Study", "Office", "Desk-2"},
		BaseServices: []config.Service{
			{Name: "rdp", Port: 3389, Label: "rdp"},
			{Name: "tcp-canary", Port: 445, Label: "smb"},
		},
	},
	{
		ID:            IDIPCamera,
		Group:         "workstation",
		Hostnames:     []string{"cam-porch", "ipc-garage", "nvr-01", "cam-driveway", "ipc-entry", "cam-patio"},
		OUIs:          []string{"44:19:B6", "BC:AD:28", "3C:EF:8C", "00:40:8C", "AC:CC:8E"},
		Firmwares:     []string{"V5.7.13 build 230706", "V5.5.800 build 210628", "V2.840.0000000.18.R"},
		Locations:     []string{"Porch", "Garage", "Entryway", "Patio"},
		HTTPTitles:    []string{"%s - IP Camera", "%s - Web Client"},
		ServerHeaders: []string{"App-webs/", "Webs"},
		Template:      "camera.html",
		LoginAction:   "/ISAPI/Security/userCheck",
		BaseServices: []config.Service{
			{Name: "http", Port: 80, Label: "http"},
			{Name: "tcp-canary", Port: 554, Label: "rtsp"},
		},
	},
	{
		ID:            IDAndroidTV,
		Group:         "edge",
		Hostnames:     []string{"livingroom-tv", "android-box", "tv-stick", "bedroom-tv", "media-box", "shield-tv"},
		OUIs:          []string{"00:04:4B", "F4:F5:D8", "54:60:09", "64:09:80"},
		Firmwares:     []string{"Android TV 12", "Android TV 11", "Google TV 12"},
		Locations:     []string{"Living Room", "Bedroom", "Den"},
		HTTPTitles:    []string{"%s", "%s - Google Cast"},
		ServerHeaders: []string{"Cast/1.56", "Cast/1.62"},
		Template:      "androidtv.html",
		LoginAction:   "/status",
		BaseServices: []config.Service{
			{Name: "tcp-canary", Port: 5555, Label: "adb"},
			{Name: "http", Port: 8008, Label: "http"},
		},
	},
	{
		ID:            IDHomeRouter,
		Group:         "edge",
		Hostnames:     []string{"ap-bedroom", "mesh-node-02", "router-backup", "ap-study", "wifi-ext01", "ap-upstairs"},
		OUIs:          []string{"04:92:26", "2C:56:DC", "AC:9E:17", "50:C7:BF", "C0:25:E9", "20:4E:7F"},
		Firmwares:     []string{"3.0.0.4.388_24243", "1.3.6 Build 20240220", "V1.0.4.128"},
		Locations:     []string{"Bedroom", "Upstairs", "Hallway", "Study"},
		HTTPTitles:    []string{"%s - Wireless AP", "%s - Router Setup"},
		ServerHeaders: []string{"httpd/2.0", "mini_httpd/1.30"},
		Template:      "router.html",
		LoginAction:   "/login.cgi",
		BaseServices: []config.Service{
			{Name: "http", Port: 80, Label: "http"},
			{Name: "tcp-canary", Port: 23, Label: "telnet"},
		},
	},
	{
		ID:        IDRaspberryPi,
		Group:     "workstation",
		Hostnames: []string{"pi-home", "rpi-dns", "node-pi", "pi-sensor", "rpi-lab", "pi-bridge"},
		OUIs:      []string{"B8:27:EB", "DC:A6:32", "E4:5F:01", "2C:CF:67"},
		OSProfiles: []OSProfile{
			{Firmware: "Debian 12 (bookworm)", SSHBanner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2", ServerHeader: "nginx/1.22.1"},
			{Firmware: "Raspbian 11 (bullseye)", SSHBanner: "SSH-2.0-OpenSSH_8.4p1 Raspbian-5+deb11u3", ServerHeader: "lighttpd/1.4.59"},
		},
		Locations:   []string{"Shelf", "Study", "Rack-A", "Closet"},
		HTTPTitles:  []string{"%s - Web Admin", "%s - Local Service"},
		Template:    "rpi.html",
		LoginAction: "/admin/login",
		BaseServices: []config.Service{
			{Name: "ssh", Port: 22, Label: "ssh"},
			{Name: "http", Port: 80, Label: "http"},
		},
	},
}

var byID map[string]Spec

func init() {
	byID = make(map[string]Spec, len(catalog))
	for _, s := range catalog {
		byID[s.ID] = s
	}
}

func All() []Spec {
	out := make([]Spec, len(catalog))
	copy(out, catalog)
	return out
}

func Get(id string) (Spec, bool) {
	s, ok := byID[id]
	return s, ok
}

func ValidateOUI(oui string) error {
	parts := strings.Split(strings.TrimSpace(oui), ":")
	if len(parts) != 3 {
		return fmt.Errorf("invalid OUI %q: expected 3 octets", oui)
	}
	b0, err := strconv.ParseUint(parts[0], 16, 8)
	if err != nil {
		return fmt.Errorf("invalid OUI %q: %w", oui, err)
	}
	if b0&0x01 != 0 {
		return fmt.Errorf("invalid OUI %q: multicast bit set", oui)
	}
	if b0&0x02 != 0 {
		return fmt.Errorf("invalid OUI %q: locally administered bit set", oui)
	}
	for _, p := range parts[1:] {
		if _, err := strconv.ParseUint(p, 16, 8); err != nil {
			return fmt.Errorf("invalid OUI %q: %w", oui, err)
		}
	}
	return nil
}

func GenerateMAC(rng *rand.Rand, oui string) (string, error) {
	if err := ValidateOUI(oui); err != nil {
		return "", err
	}
	prefix := strings.ToLower(strings.TrimSpace(oui))
	return fmt.Sprintf("%s:%02x:%02x:%02x", prefix, rng.Intn(256), rng.Intn(256), rng.Intn(256)), nil
}

func NormalizeMAC(mac string) string {
	mac = strings.ToLower(strings.TrimSpace(mac))
	mac = strings.ReplaceAll(mac, "-", ":")
	parts := strings.Split(mac, ":")
	if len(parts) != 6 {
		return mac
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

func MatchVendorOUI(mac string) string {
	norm := NormalizeMAC(mac)
	if len(norm) < 8 {
		return ""
	}
	prefix := strings.ToUpper(norm[:8])
	for _, s := range catalog {
		for _, oui := range s.OUIs {
			if strings.EqualFold(oui, prefix) {
				return s.ID
			}
		}
	}
	return ""
}
