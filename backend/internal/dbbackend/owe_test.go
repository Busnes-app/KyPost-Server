package dbbackend

import (
	"context"
	"errors"
	"testing"
	"time"
)

// What can't be done now is done later, each piece once, also when more comes meanwhile.
func TestOwe(t *testing.T) {
	defer OweEveryForTest(10 * time.Millisecond)()
	done := make(chan string, 10)
	owe := func(name string, fails int) {
		Owe(func(context.Context) error {
			if fails--; fails >= 0 {
				return errors.New("away")
			}
			done <- name
			return nil
		})
	}
	for range 2 { // twice: the first list is paid, and the next one starts again
		owe("at once", 0)
		if len(done) != 1 {
			t.Fatal("not tried at once")
		}
		owe("later", 3)
		owe("soon", 1)
		got := map[string]int{}
		for range 3 {
			select {
			case name := <-done:
				got[name]++
			case <-time.After(5 * time.Second):
				t.Fatal("still owed", got)
			}
		}
		if got["at once"] != 1 || got["later"] != 1 || got["soon"] != 1 {
			t.Fatal(got)
		}
	}
}
