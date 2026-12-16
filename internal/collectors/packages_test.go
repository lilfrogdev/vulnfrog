package collectors

import "testing"

func TestParseDpkgQuerySourcePackage(t *testing.T) {
	output := "linux-oracle\t6.8.0-1015.16\tamd64\tinstall ok installed\tlinux-meta-oracle\n" +
		"linux-image-6.8.0-1015-oracle\t6.8.0-1015.16\tamd64\tinstall ok installed\tlinux-oracle\n" +
		"curl\t8.5.0-2ubuntu10.6\tamd64\tinstall ok installed\tcurl (7.88.1)\n" +
		"openssl\t3.0.13-0ubuntu3.2\tamd64\tinstall ok installed\n"

	got := ParseDpkgQuery(output)
	if len(got) != 4 {
		t.Fatalf("packages = %d, want 4: %+v", len(got), got)
	}
	if got[0].Name != "linux-oracle" || got[0].Source != "linux-meta-oracle" {
		t.Fatalf("linux-oracle = %+v, want source linux-meta-oracle", got[0])
	}
	if got[1].Name != "linux-image-6.8.0-1015-oracle" || got[1].Source != "linux-oracle" {
		t.Fatalf("linux-image = %+v, want source linux-oracle", got[1])
	}
	if got[2].Source != "curl" {
		t.Fatalf("curl source = %q, want curl", got[2].Source)
	}
	if got[3].Name != "openssl" || got[3].Source != "" {
		t.Fatalf("4-column openssl = %+v, want empty source", got[3])
	}
}
