// Organization: Data in Peta
// Author: Arpana Shrivastva

package proto

// Protocol describes one choice in the protocol list of a service endpoint.
// Kind is how the gateway handles it:
//
//	http  - HTTP proxy (per-request load balancing, X-Forwarded-For)
//	https - TLS terminated at the gateway, then HTTP to the service
//	ssh   - SSH jump host with its own login, then the service's SSH
//	tcp   - raw TCP stream
//
// Protocols with Supported=false are listed so the choice is visible, but
// the TCP tunnel cannot carry them (ICMP, UDP-based protocols, FTP's extra
// data connections).
type Protocol struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Kind        string `json:"kind"`
	DefaultPort int    `json:"default_port"`
	Supported   bool   `json:"supported"`
	Note        string `json:"note,omitempty"`
}

// Protocols is the fixed catalog, in display order.
var Protocols = []Protocol{
	{"http", "HTTP", "http", 80, true, "web; load-balanced per request"},
	{"https", "HTTPS", "https", 443, true, "TLS ends at the server; HTTP to the service"},
	{"ssh", "SSH", "ssh", 22, true, "jump host with its own login: ssh -J user@server:port target"},
	{"tcp", "TCP (other)", "tcp", 0, true, "any TCP protocol, passed through unchanged"},
	{"rdp", "RDP (Remote Desktop)", "tcp", 3389, true, ""},
	{"vnc", "VNC", "tcp", 5900, true, ""},
	{"telnet", "Telnet", "tcp", 23, true, "unencrypted; prefer SSH"},
	{"tls", "TLS (pass-through)", "tcp", 443, true, "TLS kept end to end; the service presents its own certificate"},
	{"websocket", "WebSocket", "http", 80, true, "carried by the HTTP proxy"},
	{"grpc", "gRPC", "tcp", 50051, true, "HTTP/2 passed through as TCP"},
	{"mysql", "MySQL / MariaDB", "tcp", 3306, true, ""},
	{"postgresql", "PostgreSQL", "tcp", 5432, true, ""},
	{"mssql", "Microsoft SQL Server", "tcp", 1433, true, ""},
	{"oracle", "Oracle DB", "tcp", 1521, true, ""},
	{"mongodb", "MongoDB", "tcp", 27017, true, ""},
	{"redis", "Redis", "tcp", 6379, true, ""},
	{"clickhouse", "ClickHouse (native)", "tcp", 9000, true, ""},
	{"elasticsearch", "Elasticsearch / OpenSearch", "http", 9200, true, ""},
	{"mqtt", "MQTT", "tcp", 1883, true, ""},
	{"mqtts", "MQTT over TLS", "tcp", 8883, true, ""},
	{"amqp", "AMQP (RabbitMQ)", "tcp", 5672, true, ""},
	{"smtp", "SMTP", "tcp", 25, true, ""},
	{"submission", "SMTP submission", "tcp", 587, true, ""},
	{"smtps", "SMTPS", "tcp", 465, true, ""},
	{"imap", "IMAP", "tcp", 143, true, ""},
	{"imaps", "IMAPS", "tcp", 993, true, ""},
	{"pop3", "POP3", "tcp", 110, true, ""},
	{"pop3s", "POP3S", "tcp", 995, true, ""},
	{"ldap", "LDAP", "tcp", 389, true, ""},
	{"ldaps", "LDAPS", "tcp", 636, true, ""},
	{"git", "Git protocol", "tcp", 9418, true, ""},
	{"modbus", "Modbus/TCP", "tcp", 502, true, ""},
	{"icmp", "ICMP (ping)", "", 0, false, "not a TCP protocol; needs the packet fast path"},
	{"udp", "UDP (other)", "", 0, false, "UDP is not carried by the TCP tunnel yet"},
	{"dns", "DNS", "", 53, false, "UDP; not carried by the TCP tunnel yet"},
	{"snmp", "SNMP", "", 161, false, "UDP; not carried by the TCP tunnel yet"},
	{"ntp", "NTP", "", 123, false, "UDP; not carried by the TCP tunnel yet"},
	{"syslog", "Syslog (UDP)", "", 514, false, "UDP; not carried by the TCP tunnel yet"},
	{"sip", "SIP / VoIP", "", 5060, false, "UDP and dynamic media ports"},
	{"tftp", "TFTP", "", 69, false, "UDP"},
	{"ftp", "FTP", "", 21, false, "needs extra data connections on other ports; use SFTP (SSH)"},
}

// ProtocolByName finds a catalog entry.
func ProtocolByName(name string) (Protocol, bool) {
	for _, p := range Protocols {
		if p.Name == name {
			return p, true
		}
	}
	return Protocol{}, false
}

// Endpoint is one public port of a service, requested by an agent.
type Endpoint struct {
	Protocol string `json:"protocol" yaml:"protocol"`
	Port     int    `json:"port" yaml:"port"`
}
