package main

import (
	"os"
	"time"
	"webaudit/audit"
)

func main() {
	g, e := audit.OpenGeoIP("audit/testdata/geoip/country.mmdb", "audit/testdata/geoip/asn.mmdb", "", 4096)
	if e != nil {
		panic(e)
	}
	defer g.Close()
	_, report, e := audit.GenerateStandaloneReport([]string{"examples/geoip-sample.log"}, audit.Options{GeoIP: g, Now: func() time.Time { return time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC) }}, audit.BundleOptions{})
	if e != nil {
		panic(e)
	}
	f, e := os.Create("examples/geoip-sample-report.html")
	if e != nil {
		panic(e)
	}
	if _, e = f.WriteString(report); e != nil {
		f.Close()
		panic(e)
	}
	if e = f.Close(); e != nil {
		panic(e)
	}
}
