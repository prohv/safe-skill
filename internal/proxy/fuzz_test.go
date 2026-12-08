package proxy

import (
	"archive/tar"
	"testing"
)

func FuzzScanTarballInMemory(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("not-gzip"))
	f.Add(createTestTar([]tarEntry{
		{name: "package/package.json", body: `{"name":"fuzz","version":"1.0.0"}`, mode: 0644, typeflag: tar.TypeReg},
		{name: "package/index.js", body: "console.log(1);", mode: 0644, typeflag: tar.TypeReg},
	}))
	f.Add(createTestTar([]tarEntry{
		{name: "../../../evil.js", body: "eval('x')", mode: 0644, typeflag: tar.TypeReg},
	}))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		_, _ = ScanTarballInMemory(data, 2)
	})
}
