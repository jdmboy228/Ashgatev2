//go:build windows

package process

import "testing"

func BenchmarkLoadTables(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eps, err := loadTables()
		if err != nil {
			b.Fatal(err)
		}
		if len(eps) == 0 {
			b.Fatal("empty endpoint table")
		}
	}
}
