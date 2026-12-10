package analyze

import (
	"encoding/json"
	"errors"
	"net"
	"strings"

	"github.com/erennuygun/scannator/internal/report"
)

func (e *engine) dns(name string, data []byte) error {
	var document struct {
		Schema  string `json:"schema"`
		Records []struct {
			Name  string `json:"name"`
			Type  string `json:"type"`
			Value string `json:"value"`
			TTL   int64  `json:"ttl"`
		} `json:"records"`
	}
	if json.Unmarshal(data, &document) != nil || document.Schema != "scannator.dns.v1" {
		return errors.New("invalid DNS inventory JSON")
	}
	if len(document.Records)+len(e.result.DNSRecords) > 5000 {
		return errors.New("DNS inventory exceeds 5,000 total records")
	}
	for _, record := range document.Records {
		host := strings.ToLower(strings.TrimSuffix(record.Name, "."))
		scopeHost := strings.TrimPrefix(host, "*.")
		if err := ValidateScope(report.Scope{Name: "DNS record", Include: []string{scopeHost}}); err != nil {
			return errors.New("DNS inventory contains an invalid record name")
		}
		if record.TTL < 0 || record.TTL > 4294967295 {
			return errors.New("DNS inventory contains an invalid TTL")
		}
		kind := strings.ToUpper(record.Type)
		switch kind {
		case "A":
			ip := net.ParseIP(record.Value)
			if ip == nil || ip.To4() == nil {
				return errors.New("invalid A record value")
			}
		case "AAAA":
			ip := net.ParseIP(record.Value)
			if ip == nil || ip.To4() != nil {
				return errors.New("invalid AAAA record value")
			}
		case "CNAME", "NS", "MX", "TXT", "SOA", "CAA":
		default:
			return errors.New("unsupported DNS record type")
		}
		value := record.Value
		if kind == "TXT" {
			value = "[TXT value omitted]"
		}
		e.result.DNSRecords = append(e.result.DNSRecords, report.DNSRecord{Name: host, Type: kind, Value: value, TTL: record.TTL, InScope: InScope(scopeHost, e.options.Scope), Source: name})
	}
	e.result.Notes = append(e.result.Notes, name+": DNS records are supplied evidence, not live answers. Zone-transfer exposure was not tested.")
	return nil
}
