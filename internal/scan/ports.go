package scan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/erennuygun/scannator/internal/report"
)

var clearTextPorts = map[int]bool{21: true, 23: true, 80: true, 110: true, 143: true, 8080: true, 8000: true}

var dataStorePorts = map[int]bool{
	1433: true, 1521: true, 3306: true, 5432: true, 6379: true,
	9200: true, 9300: true, 11211: true, 27017: true, 27018: true, 2375: true,
}

var remoteAdminPorts = map[int]bool{22: true, 3389: true, 5900: true, 2376: true}

func portSeverity(port int) string {
	switch {
	case port == 23 || port == 2375:
		return "high"
	case dataStorePorts[port]:
		return "medium"
	case remoteAdminPorts[port]:
		return "low"
	case clearTextPorts[port] && port != 80:
		return "low"
	}
	return "info"
}

func (s *scanner) runPortScan(ctx context.Context) {
	addresses := s.info.ResolvedIPs
	if len(addresses) == 0 {
		lookup, cancel := context.WithTimeout(ctx, s.options.Timeout)
		defer cancel()
		resolved, err := net.DefaultResolver.LookupHost(lookup, s.target.Hostname())
		if err != nil || len(resolved) == 0 {
			s.module("port-scan", "Scanning TCP ports", func() error { return nil })
			s.report.Errors = append(s.report.Errors, "port-scan: no resolved address was available")
			return
		}
		sort.Strings(resolved)
		s.info.ResolvedIPs = resolved
		addresses = resolved
	}
	address := addresses[0]
	ports := append([]int{}, s.options.Ports...)
	s.emit("port-scan", "running", fmt.Sprintf("Scanning %d TCP ports on %s", len(ports), address))

	type openPort struct {
		port int
	}
	results := make(chan openPort, len(ports))
	var workers sync.WaitGroup
	semaphore := make(chan struct{}, s.options.Concurrency)
	var mu sync.Mutex
	open := []openPort{}
	for _, port := range ports {
		if ctx.Err() != nil {
			break
		}
		workers.Add(1)
		semaphore <- struct{}{}
		go func(port int) {
			defer workers.Done()
			defer func() { <-semaphore }()
			dialer := net.Dialer{Timeout: 1500 * time.Millisecond}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
			if err != nil {
				return
			}
			_ = conn.Close()
			mu.Lock()
			open = append(open, openPort{port: port})
			mu.Unlock()
			results <- openPort{port: port}
		}(port)
	}
	go func() { workers.Wait(); close(results) }()
	for item := range results {
		_ = item
	}
	sort.Slice(open, func(i, j int) bool { return open[i].port < open[j].port })
	if ctx.Err() != nil {
		s.emit("port-scan", "cancelled", "Port scan stopped before completion")
		return
	}
	var summary []string
	for _, item := range open {
		service := serviceName(item.port)
		severity := portSeverity(item.port)
		s.info.OpenPorts = append(s.info.OpenPorts, report.PortState{Port: item.port, Service: service, Severity: severity})
		summary = append(summary, fmt.Sprintf("%d/%s", item.port, service))
		if severity == "info" {
			continue
		}
		rule, category, title := "scan.port.exposed", "ports", "Exposed network service requires review"
		remediation := "Confirm the service is intended, patched and restricted to trusted networks."
		switch {
		case item.port == 23 || item.port == 21:
			rule = "scan.port.cleartext"
			title = "Cleartext legacy service exposed"
			category = "transport"
		case dataStorePorts[item.port]:
			rule = "scan.port.database"
			title = "Database or datastore port exposed"
			category = "data-stores"
			remediation = "Bind the datastore to a private interface, require authentication and verify network access controls."
		case remoteAdminPorts[item.port]:
			rule = "scan.port.remote-admin"
			title = "Remote administration port exposed"
			category = "administration"
			remediation = "Restrict administrative access by network policy and require strong authentication."
		}
		s.add(rule, title, severity, "high", category, "tcp:"+address,
			0, s.info.Target, fmt.Sprintf("TCP port %d (%s) accepted a connection during the active port scan.", item.port, service), remediation)
	}
	if len(open) > 0 {
		s.add("scan.port.exposed", "Open TCP services observed", "info", "high", "ports", "tcp:"+address,
			0, s.info.Target, "Open TCP ports: "+strings.Join(summary, ", ")+".", "Review each service against the intended attack surface and patch level.")
	} else {
		s.report.Notes = append(s.report.Notes, fmt.Sprintf("port-scan: no open TCP ports were observed among %d selected ports.", len(ports)))
	}
	s.emit("port-scan", "completed", fmt.Sprintf("%d open TCP ports observed on %s", len(open), address))
}
