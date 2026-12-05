package agent

import (
	"strings"
	"testing"
)

// /proc/net/route as a libvirt NAT guest shows it: two default routes (the
// higher metric must lose), a link-local route, and the gateway printed in
// little-endian hex (0x01DEA8C0 = 192.168.222.1).
const routeTable = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
enp2s0	00000000	FE7AA8C0	0003	0	0	600	00000000	0	0	0
enp1s0	00000000	01DEA8C0	0003	0	0	100	00000000	0	0	0
enp1s0	00DEA8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
down0	00000000	0101A8C0	0002	0	0	1	00000000	0	0	0
`

func TestDefaultGatewayIsTheCherryHost(t *testing.T) {
	gw, err := defaultGateway(strings.NewReader(routeTable))
	if err != nil || gw.String() != "192.168.222.1" {
		t.Fatalf("gateway %v, %v", gw, err)
	}
	if _, err := defaultGateway(strings.NewReader("Iface\tDestination\n")); err == nil || !strings.Contains(err.Error(), "-host") {
		t.Fatalf("no route: %v", err)
	}
}

// A package install runs as root with no SUDO_USER: the analyst is the
// first login account, not root, a system user or one without a home.
func TestGuessHomeSkipsRootSystemAndHomelessAccounts(t *testing.T) {
	passwd := `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
gone:x:1000:1000::/home/gone:/bin/bash
svc:x:1001:1001::/home/svc:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
analyst:x:1002:1002:Analyst:/home/analyst:/bin/bash
second:x:1003:1003::/home/second:/bin/zsh
`
	exists := func(d string) bool { return d == "/home/analyst" || d == "/home/second" || d == "/home/svc" }
	if h := guessHome(strings.NewReader(passwd), exists); h != "/home/analyst" {
		t.Fatalf("home %q", h)
	}
	if h := guessHome(strings.NewReader("root:x:0:0::/root:/bin/sh\n"), exists); h != "" {
		t.Fatalf("root only: %q", h)
	}
}

func TestOnlyThePackagedPathIsRunInPlace(t *testing.T) {
	if !packagedBin("/usr/bin/cherry-agent") || packagedBin(linuxBin) || packagedBin("/home/a/Downloads/cherry-agent") {
		t.Fatal("packagedBin")
	}
}

// A root service reaching the analyst's desktop needs their session bus and
// display: Wayland socket picked (not its .lock), Xauthority only if present.
func TestDesktopEnvReachesTheUsersSession(t *testing.T) {
	env := strings.Join(desktopEnv(1000, "analyst", "/home/analyst", "/run/user/1000",
		[]string{"bus", "wayland-0.lock", "wayland-0", "pulse"},
		func(p string) bool { return p == "/home/analyst/.Xauthority" }), "\n")
	for _, want := range []string{"HOME=/home/analyst", "USER=analyst", "XDG_RUNTIME_DIR=/run/user/1000",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "DISPLAY=:0", "WAYLAND_DISPLAY=wayland-0\n", "XAUTHORITY=/home/analyst/.Xauthority"} {
		if !strings.Contains(env+"\n", want) {
			t.Errorf("env lacks %q:\n%s", want, env)
		}
	}
	if env := strings.Join(desktopEnv(1000, "a", "/home/a", "/run/user/1000", []string{"bus"}, func(string) bool { return false }), " "); strings.Contains(env, "WAYLAND") || strings.Contains(env, "XAUTHORITY") {
		t.Errorf("X11 without Xauthority: %s", env)
	}
}
