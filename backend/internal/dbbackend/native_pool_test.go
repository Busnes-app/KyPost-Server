package dbbackend

import (
	"strconv"
	"strings"
	"testing"
)

func TestNativePoolMinimum(t *testing.T) {
	for _, postgres := range []bool{false, true} {
		for _, native := range []bool{false, true} {
			for _, size := range []int{4, NativePoolMinimum - 1, NativePoolMinimum, 16} {
				t.Run(strconv.FormatBool(postgres)+"/"+strconv.FormatBool(native)+"/"+strconv.Itoa(size), func(t *testing.T) {
					url := ""
					if postgres {
						url = "postgres://unused.invalid/postgres"
					}
					SetURLForTest(t, url)
					t.Setenv(EnvPoolSize, strconv.Itoa(size))
					err := CheckNativePool(native)
					refused := postgres && native && size < NativePoolMinimum
					if (err != nil) != refused {
						t.Fatalf("native pool boundary: %v", err)
					}
					if refused && !strings.Contains(err.Error(), EnvPoolSize+" must be at least 6") {
						t.Fatal("missing actionable capacity diagnostic", err)
					}
				})
			}
		}
	}
}
