package scan

import (
	"sort"
	"time"
)

// ProfileName is a named active-scan intensity preset.
type ProfileName string

const (
	ProfileQuick    ProfileName = "quick"
	ProfileStandard ProfileName = "standard"
	ProfileDeep     ProfileName = "deep"
)

// Profile describes the bounded request budget and default ports for a scan.
type Profile struct {
	Name            string
	CrawlPages      int
	MaxRequests     int
	Ports           []int
	ContentPaths    []string
	RequestTimeout  time.Duration
	ExternalTimeout time.Duration
}

var commonServicePorts = []int{
	21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993, 995,
	1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 4000, 5000, 5001, 5432,
	5601, 5672, 5900, 6379, 7001, 8000, 8008, 8080, 8081, 8082, 8088, 8443,
	8888, 9000, 9090, 9200, 9300, 11211, 15672, 27017, 27018,
}

var deepPorts = func() []int {
	ports := make([]int, 0, 1174)
	for port := 1; port <= 1024; port++ {
		ports = append(ports, port)
	}
	for _, port := range commonServicePorts {
		if port > 1024 {
			ports = append(ports, port)
		}
	}
	sort.Ints(ports)
	return uniqueInts(ports)
}()

var quickPaths = []string{
	"/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.env",
	"/.git/HEAD", "/server-status", "/actuator/health", "/swagger-ui.html",
}

var standardPaths = append(append([]string{}, quickPaths...),
	"/.git/config", "/backup.zip", "/backup.sql", "/phpinfo.php", "/info.php",
	"/admin/", "/login/", "/api/", "/api/docs", "/openapi.json", "/swagger.json",
	"/crossdomain.xml", "/.DS_Store", "/composer.json", "/package.json",
)

var deepPaths = append(append([]string{}, standardPaths...),
	"/.well-known/change-password", "/.htaccess", "/web.config", "/config.php",
	"/debug/", "/console/", "/metrics", "/health", "/healthz", "/readyz",
	"/actuator", "/actuator/env", "/actuator/mappings", "/druid/index.html",
	"/elmah.axd", "/trace", "/WEB-INF/web.xml", "/META-INF/MANIFEST.MF",
	"/vendor/", "/storage/", "/uploads/", "/files/", "/backup/", "/db/",
	"/sql/", "/old/", "/test/", "/tmp/", "/private/", "/adminer.php",
	"/graphql", "/graphiql", "/api/v1/", "/api/v2/", "/api/swagger.json",
	"/.svn/entries", "/.hg/hgrc", "/Dockerfile", "/docker-compose.yml",
)

// LookupProfile returns a validated profile or the standard profile.
func LookupProfile(name string) Profile {
	switch ProfileName(name) {
	case ProfileQuick:
		return Profile{Name: "quick", CrawlPages: 5, MaxRequests: 120, Ports: []int{80, 443, 3000, 8000, 8080, 8443}, ContentPaths: quickPaths, RequestTimeout: 8 * time.Second, ExternalTimeout: 2 * time.Minute}
	case ProfileDeep:
		return Profile{Name: "deep", CrawlPages: 60, MaxRequests: 1200, Ports: deepPorts, ContentPaths: deepPaths, RequestTimeout: 15 * time.Second, ExternalTimeout: 6 * time.Minute}
	default:
		return Profile{Name: "standard", CrawlPages: 25, MaxRequests: 400, Ports: commonServicePorts, ContentPaths: standardPaths, RequestTimeout: 10 * time.Second, ExternalTimeout: 4 * time.Minute}
	}
}

// ValidProfile reports whether the given name is a supported profile.
func ValidProfile(name string) bool {
	return name == string(ProfileQuick) || name == string(ProfileStandard) || name == string(ProfileDeep)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func uniqueInts(values []int) []int {
	seen := make(map[int]bool, len(values))
	result := values[:0]
	for _, value := range values {
		if value <= 0 || value > 65535 || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

var portServices = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
	110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
	445: "smb", 587: "smtp-submission", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
	3000: "dev-server", 3306: "mysql", 3389: "rdp", 4000: "dev-server",
	5000: "dev-server", 5001: "dev-server-tls", 5432: "postgresql",
	5601: "kibana", 5672: "amqp", 5900: "vnc", 6379: "redis", 7001: "weblogic",
	8000: "http-alt", 8008: "http-alt", 8080: "http-alt", 8081: "http-alt",
	8082: "http-alt", 8088: "http-alt", 8443: "https-alt", 8888: "http-alt",
	9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch", 9300: "elasticsearch",
	11211: "memcached", 15672: "rabbitmq-management", 27017: "mongodb", 27018: "mongodb",
}

func serviceName(port int) string {
	if value, ok := portServices[port]; ok {
		return value
	}
	return "unknown"
}
