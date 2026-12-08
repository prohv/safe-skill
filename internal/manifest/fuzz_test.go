package manifest

import "testing"

func FuzzScanPackageJSON(f *testing.F) {
	f.Add([]byte(`{"name":"pkg","scripts":{"postinstall":"node -e \"eval(1)\""}}`))
	f.Add([]byte(`{"name":`))
	f.Add([]byte(`{}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		_, _ = ScanPackageJSON("package.json", data)
	})
}
