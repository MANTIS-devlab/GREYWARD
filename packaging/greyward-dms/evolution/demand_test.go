package location

import (
	"testing"
	"time"

	"github.com/duxlabs-dev/dux-shell/core/internal/geolocation"
)

type fakeClient struct {
	events chan string
}

func (f *fakeClient) GetLocation() (geolocation.Location, error) {
	return geolocation.Location{Latitude: 30, Longitude: 2}, nil
}
func (f *fakeClient) Subscribe(id string) chan geolocation.Location {
	f.events <- "start"
	return make(chan geolocation.Location)
}
func (f *fakeClient) Unsubscribe(id string) { f.events <- "stop" }
func (f *fakeClient) Close()                {}

func TestLocationLifetime(t *testing.T) {
	f := &fakeClient{events: make(chan string, 8)}
	m, err := NewManager(f)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-f.events:
			if got != want {
				t.Fatalf("got %q, wanted %q", got, want)
			}
		case <-time.After(150 * time.Millisecond):
			if want != "" {
				t.Fatal("missing", want)
			}
		}
	}
	m.GetState()
	expect("")
	a := m.Subscribe("left")
	expect("start")
	b := m.Subscribe("right")
	m.Unsubscribe("left", a)
	expect("")
	m.Unsubscribe("right", b)
	expect("stop")
	expect("")
	if m.GetState().Latitude != 0 {
		t.Fatal("retained last fix")
	}
	c := m.Subscribe("left")
	expect("start")
	m.Unsubscribe("left", c)
	expect("stop")
}
