package geolocation

import (
	"os"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type fakeLocation struct {
	events chan string
}

func (f *fakeLocation) GetClient() (dbus.ObjectPath, *dbus.Error) {
	f.events <- "client"
	return "/test/client", nil
}

func (f *fakeLocation) Set(string, string, dbus.Variant) *dbus.Error { return nil }

func (f *fakeLocation) Start() *dbus.Error {
	f.events <- "start"
	return nil
}

func (f *fakeLocation) Stop() *dbus.Error {
	f.events <- "stop"
	return nil
}

func TestExplicitLocationBus(t *testing.T) {
	if os.Getenv("GREYWARD_TEST_PRIVATE_BUS") != "1" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Skip("requires isolated dbus-run-session")
	}
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f := &fakeLocation{events: make(chan string, 8)}
	for _, spec := range [][2]string{
		{dbusGeoClueManagerPath, dbusGeoClueManagerInterface},
		{"/test/client", dbusGeoClueClientInterface},
		{"/test/client", "org.freedesktop.DBus.Properties"},
	} {
		if err := conn.Export(f, dbus.ObjectPath(spec[0]), spec[1]); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := conn.RequestName(dbusGeoClueService, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal("no private GeoClue service", err)
	}
	c := NewClient()
	defer c.Close()
	if _, err := c.GetLocation(); err == nil || len(f.events) != 0 {
		t.Fatal("passive read acquired location")
	}
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-f.events:
			if got != want {
				t.Fatalf("got %s, expected %s", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no event", want)
		}
	}
	for i := 0; i < 3; i++ {
		c.Subscribe("test")
		expect("client")
		expect("start")
		c.Unsubscribe("test")
		expect("stop")
	}
}
