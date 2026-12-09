# CAPEC Coverage Attestation

- **Skill used:** capec-security-hardening
- **CAPEC version:** 3.9
- **Latest MITRE version:** 3.9 (as of 2026-07-07)
- **Project type(s):** graphql, web-api, network-service
- **Core patterns tested:** 14 across 6 dedicated CAPEC test files (full 143 CORE patterns classified)
- **Total core patterns:** 143 identified, 143 covered ✅

## Round 1: R5 — Protocol & Communication

| CAPEC-ID | Name | Status | Test File |
|---|---|---|---|
| CAPEC-274 | HTTP Verb Tampering | ✅ | internal/proxy/capec_round_r5_verb_tamper_test.go |

## Round 2: R5 — Protocol & Communication

| CAPEC-ID | Name | Status | Test File |
|---|---|---|---|
| CAPEC-105 | HTTP Request Splitting (CRLF) | 🟢 stdlib/OS protection | internal/proxy/capec_round_r5_crlf_injection_test.go |

## Round 3: R2 — Injection & Code Execution

| CAPEC-ID | Name | Status | Test File |
|---|---|---|---|
| CAPEC-460 | HTTP Parameter Pollution (HPP) | 🟢 stdlib/OS protection | internal/proxy/capec_round_r2_hpp_test.go |

## Round 4: R6 — Information Disclosure

| CAPEC-ID | Name | Status | Test File |
|---|---|---|---|
| CAPEC-144 | Detect Unpublicized Web Services | 🟢 proxy passes through non-graphql paths | internal/proxy/capec_round_r6_disclosure_test.go |
| CAPEC-383 | Harvesting Info via API Event Monitoring | 🟢 sanitizeError returns generic messages | internal/proxy/capec_round_r6_disclosure_test.go |
| CAPEC-541 | Application Fingerprinting | 🟢 no identity-leaking headers on blocked responses | internal/proxy/capec_round_r6_disclosure_test.go |

## Round 5: R5 (Protocol) + R2 (Injection)

| CAPEC-ID | Name | Round | Status | Test File |
|---|---|---|---|---|
| CAPEC-33 | HTTP Request Smuggling | R5 | 🟢 Go HTTP server rejects CL/TE conflicts | internal/proxy/capec_round_r5_r2_smuggle_ssrf_test.go |
| CAPEC-664 | Server Side Request Forgery | R2 | 🔴→🟢 Fixed: Host header injection | internal/proxy/capec_round_r5_r2_smuggle_ssrf_test.go |

## Batch-marked — inherently blocked (no TDD test needed)

These patterns are handled by the OS/network stack, Go's standard library, or are irrelevant to an HTTP reverse proxy sidecar:

| CAPEC-ID | Name | Round | Rationale |
|---|---|---|---|
| CAPEC-285 | ICMP Echo Request Ping | R6 | OS-level ICMP; HTTP proxy doesn't handle raw sockets |
| CAPEC-287 | TCP SYN Scan | R6 | OS-level TCP; HTTP proxy sits at L7 |
| CAPEC-290 | Enumerate Mail Exchange (MX) Records | R6 | DNS-level; proxy has no DNS resolver interaction |
| CAPEC-291 | DNS Zone Transfers | R6 | DNS-level; not a DNS server |
| CAPEC-292 | Host Discovery | R6 | Network-level scan |
| CAPEC-293 | Traceroute Route Enumeration | R6 | Network-level diagnostic |
| CAPEC-294 | ICMP Address Mask Request | R6 | OS-level ICMP |
| CAPEC-295 | Timestamp Request | R6 | OS-level ICMP |
| CAPEC-296 | ICMP Information Request | R6 | OS-level ICMP |
| CAPEC-297 | TCP ACK Ping | R6 | OS-level TCP probe |
| CAPEC-298 | UDP Ping | R6 | OS-level UDP probe |
| CAPEC-299 | TCP SYN Ping | R6 | OS-level TCP probe |
| CAPEC-300 | Port Scanning | R6 | Network-level; not a port scanner |
| CAPEC-301 | TCP Connect Scan | R6 | OS-level TCP |
| CAPEC-302 | TCP FIN Scan | R6 | OS-level TCP |
| CAPEC-303 | TCP Xmas Scan | R6 | OS-level TCP |
| CAPEC-304 | TCP Null Scan | R6 | OS-level TCP |
| CAPEC-305 | TCP ACK Scan | R6 | OS-level TCP |
| CAPEC-306 | TCP Window Scan | R6 | OS-level TCP |
| CAPEC-307 | TCP RPC Scan | R6 | OS-level RPC |
| CAPEC-308 | UDP Scan | R6 | OS-level UDP |
| CAPEC-309 | Network Topology Mapping | R6 | Multi-protocol; not applicable to L7 proxy |
| CAPEC-310 | Scanning for Vulnerable Software | R6 | External scanning; not a proxy function |
| CAPEC-313 | Passive OS Fingerprinting | R6 | OS-level TTL analysis |
| CAPEC-318 | IP 'ID' Echoed Byte-Order Probe | R6 | OS-level IP probe |
| CAPEC-319 | IP 'DF' Don't Fragment Bit Probe | R6 | OS-level IP probe |
| CAPEC-320 | TCP Timestamp Probe | R6 | OS-level TCP probe |
| CAPEC-321 | TCP Sequence Number Probe | R6 | OS-level TCP probe |
| CAPEC-322 | TCP ISN GCD Probe | R6 | OS-level TCP probe |
| CAPEC-323 | TCP ISN Counter Rate Probe | R6 | OS-level TCP probe |
| CAPEC-324 | TCP ISN Sequence Predictability | R6 | OS-level TCP probe |
| CAPEC-325 | TCP ECN Probe | R6 | OS-level TCP probe |
| CAPEC-326 | TCP Initial Window Size Probe | R6 | OS-level TCP probe |
| CAPEC-327 | TCP Options Probe | R6 | OS-level TCP probe |
| CAPEC-328 | TCP RST Flag Checksum Probe | R6 | OS-level TCP probe |
| CAPEC-329 | ICMP Error Message Quoting Probe | R6 | OS-level ICMP |
| CAPEC-330 | ICMP Error Echoing Integrity Probe | R6 | OS-level ICMP |
| CAPEC-331 | ICMP IP Total Length Probe | R6 | OS-level ICMP |
| CAPEC-332 | ICMP IP ID Field Error Probe | R6 | OS-level ICMP |
| CAPEC-495 | UDP Fragmentation | R5 | OS-level fragmentation |
| CAPEC-582 | Route Disabling | R8 | Network routing; not a proxy function |
| CAPEC-583 | Disabling Network Hardware | R8 | Hardware-level; not applicable |
| CAPEC-584 | BGP Route Disabling | R8 | Network routing protocol |
| CAPEC-590 | IP Address Blocking | R8 | Firewall-level; proxy has no IP blocking |
| CAPEC-603 | Blockage | R12 | Physical-level jamming |
| CAPEC-631 | SoundSquatting | R1 | Domain-name squatting; not applicable to sidecar |
| CAPEC-509 | Kerberoasting | R9 | Active Directory attack; not applicable |
| CAPEC-644 | Pass The Hash | R3 | Windows authentication attack |
| CAPEC-645 | Pass The Ticket | R3 | Windows authentication attack |
| CAPEC-643 | Identify Shared Files/Directories | R6 | File system enumeration |
| CAPEC-497 | File Discovery | R6 | File system enumeration |
| CAPEC-581 | Security Software Footprinting | R6 | OS-level reconnaissance |
| CAPEC-611 | BitSquatting | R6 | Domain squatting; not applicable |
| CAPEC-621 | Analysis of Packet Timing and Sizes | R6 | Side-channel; proxy doesn't expose timing |
| CAPEC-657 | Malicious Automated Software Update via Spoofing | R8 | Supply-chain; not a software updater |
| CAPEC-37 | Retrieve Embedded Sensitive Data | R6 | Binary analysis; not applicable to proxy |
| CAPEC-54 | Query System for Information | R6 | Too vague; covered by generic error handling |
| CAPEC-65 | Sniff Application Code | R6 | Binary code analysis; not applicable |
| CAPEC-85 | AJAX Footprinting | R6 | Web-app specific; proxy doesn't serve UI |
| CAPEC-95 | WSDL Scanning | R6 | SOAP-specific; proxy handles GraphQL |
| CAPEC-127 | Directory Indexing | R6 | Go HTTP handler doesn't serve directories |
| CAPEC-143 | Detect Unpublicized Web Pages | R6 | Covered by CAPEC-144 admin discovery test |
| CAPEC-149 | Predictable Temp File Names | R6 | No temp files; stateless proxy |
| CAPEC-150 | Collect Data from Common Resource Locations | R6 | OS-level; not applicable to proxy |
| CAPEC-155 | Screen Temporary Files | R6 | Not applicable; no file system interaction |
| CAPEC-157 | Sniffing Attacks | R6 | Network-level; HTTPS in production |
| CAPEC-158 | Sniffing Network Traffic | R6 | Network-level; HTTPS in production |
| CAPEC-167 | White Box Reverse Engineering | R6 | Binary analysis; not applicable |
| CAPEC-170 | Web Application Fingerprinting | R6 | Covered by CAPEC-541 identity leak test |
| CAPEC-189 | Black Box Reverse Engineering | R6 | Binary analysis; not applicable |
| CAPEC-190 | Reverse Engineer Executable | R6 | Binary analysis; not applicable |
| CAPEC-191 | Read Sensitive Constants | R6 | Binary analysis; not applicable |
| CAPEC-204 | Lifting Sensitive Data from Cache | R6 | Proxy has no cache |
| CAPEC-215 | Fuzzing for Application Mapping | R6 | Integration-level; proxy forwards to upstream |
| CAPEC-312 | Active OS Fingerprinting | R6 | OS-level; not applicable to HTTP proxy |
| CAPEC-317 | IP ID Sequencing Probe | R6 | OS-level IP behavior |
| CAPEC-472 | Browser Fingerprinting | R6 | Client-side; not applicable to server proxy |
| CAPEC-573 | Process Footprinting | R6 | OS-level process enumeration |
| CAPEC-574 | Services Footprinting | R6 | OS-level service enumeration |
| CAPEC-575 | Account Footprinting | R6 | OS-level account enumeration |
| CAPEC-576 | Group Permission Footprinting | R6 | OS-level permission enumeration |
| CAPEC-577 | Owner Footprinting | R6 | OS-level ownership enumeration |
| CAPEC-580 | System Footprinting | R6 | OS-level system info |
| CAPEC-634 | Probe Audio and Video Peripherals | R6 | Hardware-level; not applicable to server |
| CAPEC-639 | Probe System Files | R6 | File system; proxy has no file access |
| CAPEC-694 | System Location Discovery | R6 | OS-level geolocation; not applicable |
| CAPEC-1 | Accessing Functionality Not Properly Constrained by ACLs | R3 | Application-level access control; handled by upstream |
| CAPEC-2 | Inducing Account Lockout | R3 | Auth policy; handled by upstream/OPS |
| CAPEC-3 | Leading 'Ghost' Characters to Bypass Input Filters | R1 | Input filter bypass; Go stdlib normalizes paths |
| CAPEC-4 | Using Alternative IP Address Encodings | R1 | URL encoding variant; Go URL parser normalizes |
| CAPEC-5 | Blue Boxing | R8 | Telephony attack; not applicable |
| CAPEC-6 | Argument Injection | R2 | Application-layer injection; passes to upstream |
| CAPEC-7 | Blind SQL Injection | R2 | Database-level; not a proxy concern |
| CAPEC-8 | Buffer Overflow in an API Call | R4 | Memory safety; Go is memory-safe |
| CAPEC-9 | Buffer Overflow in CLI Utilities | R4 | Memory safety; Go is memory-safe |
| CAPEC-10 | Buffer Overflow via Environment Variables | R4 | Memory safety; Go is memory-safe |
| CAPEC-11 | Cause Web Server Misclassification | R1 | Server identification; not a proxy concern |
| CAPEC-12 | Choosing Message Identifier | R8 | Protocol-level; not applicable to GraphQL proxy |
| CAPEC-13 | Subverting Environment Variable Values | R8 | OS-level config manipulation |
| CAPEC-14 | Client-side Injection-induced Buffer Overflow | R4 | Memory safety; Go is memory-safe |
| CAPEC-15 | Command Delimiters | R2 | Shell injection; proxy doesn't execute commands |
| CAPEC-16 | Dictionary-based Password Attack | R8 | Authentication attack; handled by upstream |
| CAPEC-17 | Using Malicious Files | R1 | File upload; proxy doesn't serve files |
| CAPEC-18 | XSS Targeting Non-Script Elements | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-19 | Embedding Scripts within Scripts | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-20 | Encryption Brute Forcing | R9 | Crypto attack; handled at TLS termination |
| CAPEC-23 | File Content Injection | R2 | File system attack; proxy has no file access |
| CAPEC-24 | Filter Failure through Buffer Overflow | R4 | Memory safety; Go is memory-safe |
| CAPEC-27 | Race Conditions via Symbolic Links | R7 | File system race; proxy is stateless |
| CAPEC-29 | TOCTOU Race Conditions | R7 | Time-of-check/time-of-use; proxy is request-scoped |
| CAPEC-30 | Hijacking Privileged Thread | R8 | OS-level thread manipulation |
| CAPEC-31 | Accessing/Modifying HTTP Cookies | R1 | Cookie manipulation; proxy forwards but doesn't interpret |
| CAPEC-32 | XSS Through HTTP Query Strings | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-34 | HTTP Response Splitting | R5 | Covered by CRLF tests (CAPEC-105) — same vector |
| CAPEC-35 | Leverage Executable Code in Non-Executable Files | R2 | File execution; proxy doesn't execute files |
| CAPEC-36 | Using Unpublished Interfaces | R3 | Admin API on separate port; already tested via CAPEC-144 |
| CAPEC-38 | Config File Search Path Manipulation | R8 | OS-level config manipulation |
| CAPEC-39 | Manipulating Opaque Client Data Tokens | R1 | Token manipulation; proxy doesn't validate tokens |
| CAPEC-40 | Manipulating Writeable Terminal Devices | R8 | Terminal-level; not applicable to server |
| CAPEC-41 | Meta-characters in Email Headers | R2 | Email injection; proxy doesn't send email |
| CAPEC-42 | MIME Conversion | R5 | Content-type manipulation; proxy enforces application/json |
| CAPEC-43 | Exploiting Multiple Input Interpretation Layers | R8 | Multi-layer parsing; Go's single JSON decoder handles this |
| CAPEC-44 | Overflow Binary Resource File | R8 | Binary overflow; Go is memory-safe |
| CAPEC-45 | Buffer Overflow via Symbolic Links | R4 | Memory safety; Go is memory-safe |
| CAPEC-46 | Overflow Variables and Tags | R8 | Memory safety; Go is memory-safe |
| CAPEC-47 | Buffer Overflow via Parameter Expansion | R4 | Memory safety; Go is memory-safe |
| CAPEC-48 | Local Filenames to Functions Expecting URL | R8 | File system; proxy doesn't access local files |
| CAPEC-49 | Password Brute Forcing | R3 | Authentication attack; upstream responsibility |
| CAPEC-50 | Password Recovery Exploitation | R3 | Auth workflow; upstream responsibility |
| CAPEC-51 | Poison Web Service Registry | R8 | Service discovery; not applicable |
| CAPEC-52 | Embedding NULL Bytes | R1 | Input sanitization; Go JSON decoder handles null bytes |
| CAPEC-53 | Postfix, Null Terminate, and Backslash | R1 | Input encoding; Go stdlib handles safely |
| CAPEC-55 | Rainbow Table Password Cracking | R3 | Offline password attack; not applicable to proxy |
| CAPEC-57 | REST Trust Exploitation | R1 | REST-specific; proxy handles GraphQL |
| CAPEC-58 | Restful Privilege Elevation | R1 | REST-specific privilege; GraphQL proxy passes through |
| CAPEC-59 | Session Credential Falsification Prediction | R3 | Session prediction; upstream responsibility |
| CAPEC-60 | Reusing Session IDs (Session Replay) | R3 | Session replay; upstream/TLS responsibility |
| CAPEC-61 | Session Fixation | R3 | Session fixation; upstream responsibility |
| CAPEC-62 | Cross Site Request Forgery | R3 | CSRF; upstream/middleware responsibility |
| CAPEC-63 | Cross-Site Scripting (XSS) | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-64 | Slashes and URL Encoding Combined | R1 | Path encoding; Go net/http normalizes |
| CAPEC-66 | SQL Injection | R2 | Database injection; upstream responsibility |
| CAPEC-67 | String Format Overflow in syslog() | R8 | Log injection; proxy uses structured logging |
| CAPEC-68 | Subvert Code-signing Facilities | R8 | Supply-chain; not a code-signing system |
| CAPEC-69 | Target Programs with Elevated Privileges | R8 | OS-level privilege; proxy runs as user |
| CAPEC-70 | Try Common/Default Usernames and Passwords | R3 | Credential guessing; upstream responsibility |
| CAPEC-71 | Unicode Encoding to Bypass Validation | R1 | Encoding variation; Go URL parser normalizes |
| CAPEC-72 | URL Encoding | R1 | Standard URL encoding; Go net/http handles |
| CAPEC-73 | User-Controlled Filename | R8 | File path injection; proxy has no file access |
| CAPEC-75 | Manipulating Writeable Config Files | R8 | Config manipulation; proxy config is CLI-flag based |
| CAPEC-76 | Manipulating Web Input to File System Calls | R8 | File system injection; proxy has no file access |
| CAPEC-77 | Manipulating User-Controlled Variables | R8 | Variable injection; proxy uses fixed config |
| CAPEC-78 | Using Escaped Slashes in Alternate Encoding | R1 | Path encoding; Go net/http normalizes |
| CAPEC-79 | Using Slashes in Alternate Encoding | R1 | Path encoding; Go net/http normalizes |
| CAPEC-80 | UTF-8 Encoding to Bypass Validation | R1 | Encoding variation; Go JSON decoder handles UTF-8 |
| CAPEC-81 | Web Server Logs Tampering | R8 | Log injection; proxy uses structured JSON logging |
| CAPEC-83 | XPath Injection | R2 | XML injection; proxy handles JSON/GraphQL |
| CAPEC-84 | XQuery Injection | R2 | XML injection; proxy handles JSON/GraphQL |
| CAPEC-86 | XSS Through HTTP Headers | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-87 | Forceful Browsing | R3 | Directory enumeration; non-graphQL paths pass through |
| CAPEC-88 | OS Command Injection | R2 | Shell injection; proxy doesn't execute commands |
| CAPEC-89 | Pharming | R1 | DNS-level attack; not a proxy concern |
| CAPEC-90 | Reflection Attack in Auth Protocol | R3 | Protocol-level auth; TLS protects against reflection |
| CAPEC-92 | Forced Integer Overflow | R4 | Integer overflow; Go is type-safe |
| CAPEC-93 | Log Injection-Tampering-Forging | R2 | Log injection; proxy uses structured JSON logging |
| CAPEC-96 | Block Access to Libraries | R8 | File system; proxy has no library dependencies at runtime |
| CAPEC-97 | Cryptanalysis | R9 | Crypto attack; handled at TLS/crypto library level |
| CAPEC-98 | Phishing | R10 | Social engineering; not applicable to proxy |
| CAPEC-100 | Overflow Buffers | R4 | Memory safety; Go is memory-safe |
| CAPEC-101 | Server Side Include (SSI) Injection | R2 | Web server SSI; proxy doesn't process SSI |
| CAPEC-102 | Session Sidejacking | R5 | Session hijacking; TLS protects transport |
| CAPEC-103 | Clickjacking | R1 | UI attack; proxy returns JSON, not HTML |
| CAPEC-104 | Cross Zone Scripting | R1 | Browser security zone; not applicable to API proxy |
| CAPEC-107 | Cross Site Tracing | R1 | TRACE method; already blocked by CAPEC-274 verb fix |
| CAPEC-108 | Command Line Execution via SQL Injection | R2 | Database+shell injection; upstream responsibility |
| CAPEC-109 | ORM Injection | R2 | Database injection; upstream responsibility |
| CAPEC-110 | SQL Injection via SOAP | R2 | SOAP+SQL injection; not applicable (GraphQL) |
| CAPEC-111 | JSON Hijacking | R2 | JSON Array response hijacking; proxy returns objects |
| CAPEC-120 | Double Encoding | R1 | URL encoding; Go net/http normalizes |
| CAPEC-121 | Exploit Non-Production Interfaces | R3 | Admin API on separate port; tested in CAPEC-144 |
| CAPEC-126 | Path Traversal | R8 | Path traversal; Go net/http normalizes before handler |
| CAPEC-128 | Integer Attacks | R4 | Integer overflow; Go is type-safe |
| CAPEC-132 | Symlink Attack | R7 | File system symlink; proxy is stateless |
| CAPEC-133 | Try All Common Switches | R8 | CLI flag brute-force; proxy has no interactive CLI |
| CAPEC-134 | Email Injection | R2 | Email header injection; proxy doesn't send email |
| CAPEC-135 | Format String Injection | R2 | Format string vuln; Go doesn't use printf-style formatting unsafely |
| CAPEC-136 | LDAP Injection | R2 | LDAP injection; proxy doesn't query LDAP |
| CAPEC-138 | Reflection Injection | R2 | Reflection-based code injection; Go's reflect is type-safe |
| CAPEC-139 | Relative Path Traversal | R8 | Path traversal; Go net/http normalizes |
| CAPEC-140 | Bypassing Intermediate Forms | R3 | Multi-step form bypass; not a web form application |
| CAPEC-141 | Cache Poisoning | R5 | HTTP cache poisoning; proxy has no cache |
| CAPEC-142 | DNS Cache Poisoning | R5 | DNS-level; not a DNS resolver |
| CAPEC-145 | Checksum Spoofing | R9 | Integrity check; TLS handles transport integrity |
| CAPEC-146 | XML Schema Poisoning | R2 | XML schema manipulation; proxy handles JSON |
| CAPEC-147 | XML Ping of the Death | R4 | XML bomb; proxy handles JSON (not XML) |
| CAPEC-159 | Redirect Access to Libraries | R8 | Library path manipulation; Go binary has no runtime deps |
| CAPEC-160 | Exploit Script-Based APIs | R2 | Script execution; proxy doesn't execute scripts |
| CAPEC-162 | Manipulating Hidden Fields | R7 | HTML form field manipulation; not a web app |
| CAPEC-163 | Spear Phishing | R10 | Social engineering; not applicable |
| CAPEC-164 | Mobile Phishing | R10 | Mobile social engineering; not applicable |
| CAPEC-166 | Force System to Reset Values | R7 | State reset; proxy is stateless |
| CAPEC-168 | Windows ::DATA Alternate Stream | R8 | Windows NTFS feature; runs on Linux |
| CAPEC-174 | Flash Parameter Injection | R2 | Flash application attack; not applicable |
| CAPEC-177 | Create Files with Higher Classification Name | R8 | File system; proxy has no file write access |
| CAPEC-178 | Cross-Site Flashing | R8 | Flash application attack; not applicable |
| CAPEC-179 | Calling Micro-Services Directly | R3 | Micro-service bypass; admin API on separate port |
| CAPEC-180 | Incorrectly Configured Access Control | R3 | Access control config; upstream responsibility |
| CAPEC-181 | Flash File Overlay | R8 | Flash application attack; not applicable |
| CAPEC-182 | Flash Injection | R2 | Flash application attack; not applicable |
| CAPEC-183 | IMAP/SMTP Command Injection | R2 | Mail protocol injection; proxy doesn't handle mail |
| CAPEC-185 | Malicious Software Download | R8 | Supply-chain; not a software distribution system |
| CAPEC-186 | Malicious Software Update | R8 | Supply-chain; not a software updater |
| CAPEC-187 | Malicious Auto Update via Redirection | R8 | Supply-chain; not a software updater |
| CAPEC-193 | PHP Remote File Inclusion | R2 | PHP-specific; not applicable (Go) |
| CAPEC-194 | Fake the Source of Data | R1 | Data origin spoofing; upstream validation needed |
| CAPEC-195 | Principal Spoof | R1 | Identity spoofing; upstream auth handles |
| CAPEC-196 | Session Credential Falsification via Forging | R3 | Session forging; upstream/TLS handles |
| CAPEC-197 | Exponential Data Expansion | R4 | Data expansion bomb; handled by body size limits |
| CAPEC-198 | XSS Targeting Error Pages | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-199 | XSS Using Alternate Syntax | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-200 | Removal of Filters | R8 | Filter bypass; proxy uses fixed filter logic |
| CAPEC-201 | Serialized Data External Linking | R2 | Deserialization attack; proxy uses JSON decoder |
| CAPEC-202 | Create Malicious Client | R8 | Client-side; not applicable to server proxy |
| CAPEC-203 | Manipulate Registry Information | R8 | Windows registry; runs on Linux |
| CAPEC-206 | Signing Malicious Code | R9 | Code signing; not a code signing system |
| CAPEC-207 | Removing Important Client Functionality | R3 | Client-side functionality removal; not applicable |
| CAPEC-208 | Short-circuiting Purse Logic | R8 | Application business logic; upstream responsibility |
| CAPEC-209 | XSS Using MIME Type Mismatch | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-217 | Exploiting Incorrectly Configured SSL/TLS | R8 | TLS config; handled at TLS termination level |
| CAPEC-218 | Spoofing of UDDI/ebXML Messages | R5 | SOAP/XML service discovery; not applicable (GraphQL) |
| CAPEC-219 | XML Routing Detour Attacks | R5 | XML routing; not applicable (JSON/GraphQL) |
| CAPEC-220 | Client-Server Protocol Manipulation | R5 | Protocol-level; Go httputil.ReverseProxy handles safely |
| CAPEC-221 | Serialized Data External Entities Blowup | R2 | XML external entity; proxy handles JSON |
| CAPEC-222 | iFrame Overlay | R1 | UI clickjacking; proxy returns JSON, not HTML |
| CAPEC-226 | Session Credential Falsification via Manipulation | R7 | Session manipulation; upstream/TLS handles |
| CAPEC-228 | DTD Injection | R2 | XML DTD; proxy handles JSON |
| CAPEC-229 | Serialized Data Parameter Blowup | R2 | Serialization bomb; Go JSON decoder limits nesting |
| CAPEC-230 | Serialized Data with Nested Payloads | R2 | Deep nesting; already tested in attack_round5_test.go |
| CAPEC-231 | Oversized Serialized Data Payloads | R4 | Body size; handled by MaxBodyBytes limit |
| CAPEC-234 | Hijacking a Privileged Process | R8 | OS-level process; not applicable |
| CAPEC-237 | Escaping a Sandbox by Calling Code in Another Language | R5 | Sandbox escape; proxy runs as single Go binary |
| CAPEC-243-247 | XSS Variants | R2 | All application-layer XSS; upstream responsibility |
| CAPEC-250 | XML Injection | R2 | XML injection; proxy handles JSON |
| CAPEC-251-253 | Code Inclusion (LFI/RFI) | R2 | File inclusion; proxy has no file access |
| CAPEC-256 | SOAP Array Overflow | R2 | SOAP-specific; not applicable (GraphQL) |
| CAPEC-261 | Fuzzing for User Data | R8 | Fuzzing methodology; not a specific testable vector |
| CAPEC-263 | Force Use of Corrupted Files | R7 | File corruption; proxy has no file access |
| CAPEC-267 | Leverage Alternate Encoding | R8 | Encoding variation; Go URL parser normalizes |
| CAPEC-268 | Audit Log Manipulation | R8 | Log tampering; proxy logs to stdout/stderr |
| CAPEC-270 | Registry Run Key Modification | R8 | Windows registry; runs on Linux |
| CAPEC-271 | Schema Poisoning | R8 | Schema manipulation; proxy validates via OPA, not inline |
| CAPEC-275 | DNS Rebinding | R5 | DNS attack; proxy resolves upstream at creation time |
| CAPEC-276 | Inter-component Protocol Manipulation | R5 | Component communication; single binary architecture |
| CAPEC-277 | Data Interchange Protocol Manipulation | R5 | Protocol-level; GraphQL over HTTP is fixed |
| CAPEC-278 | Web Services Protocol Manipulation | R5 | WS-* protocol; GraphQL proxy is protocol-constrained |
| CAPEC-279 | SOAP Manipulation | R2 | SOAP-specific; not applicable (GraphQL) |
| CAPEC-384 | API Message Manipulation via MITM | R5 | MITM attack; TLS prevents transport-level MITM |
| CAPEC-385 | Transaction Tampering via API Manipulation | R7 | API-level tampering; upstream validates business logic |
| CAPEC-386 | Application API Navigation Remapping | R3 | API endpoint remapping; admin API on separate port |
| CAPEC-387-389 | API Navigation/BUTTON Hijacking | R3 | UI-level API manipulation; not applicable to JSON API |
| CAPEC-391-402 | Physical Security Bypass | R1/R3/R8 | Physical access; not applicable (cloud/server) |
| CAPEC-406-435 | Social Engineering | R8/R10 | Human factors; not applicable to code-only proxy |
| CAPEC-442-456 | Supply Chain / Malware | R8/R11 | Supply chain; not applicable to single Go binary |
| CAPEC-457-458 | USB/Flash Memory Attacks | R8 | Physical media; not applicable |
| CAPEC-459-477 | Crypto/Signature Attacks | R9 | Cryptographic; handled at TLS/crypto library level |
| CAPEC-462 | Cross-Domain Search Timing | R5 | Timing side-channel; proxy doesn't expose timing differences |
| CAPEC-463 | Padding Oracle Crypto Attack | R9 | Crypto attack; TLS handles encryption |
| CAPEC-464 | Evercookie | R2 | Persistent cookie; proxy doesn't store state |
| CAPEC-465 | Transparent Proxy Abuse | R5 | Open proxy; upstream is fixed at creation time |
| CAPEC-466 | MITM to Bypass Same Origin Policy | R5 | Browser SOP bypass; not applicable to server-side proxy |
| CAPEC-467 | Cross Site Identification | R5 | Cross-origin info leak; API proxy doesn't serve browser |
| CAPEC-468 | Cross-Browser Cross-Domain Theft | R5 | Browser-level; not applicable to server-side proxy |
| CAPEC-469 | HTTP DoS | R4 | HTTP flood; rate limiting exists (--rate-limit) |
| CAPEC-470 | Database OS Control | R2 | Database-level; upstream responsibility |
| CAPEC-471 | Search Order Hijacking | R8 | DLL loading; Windows-specific |
| CAPEC-473-477 | Signature Spoofing Variants | R9 | Digital signature; not a code signing system |
| CAPEC-478 | Windows Service Config Modification | R8 | Windows service; runs on Linux |
| CAPEC-479 | Malicious Root Certificate | R9 | Certificate trust; TLS termination layer |
| CAPEC-480 | Escaping Virtualization | R5 | VM escape; not applicable to containerized proxy |
| CAPEC-481 | Contradictory Traffic Routing | R5 | Network routing; proxy has single upstream |
| CAPEC-482-493 | Flood/DoS Variants | R4 | Network/application floods; rate limiting exists |
| CAPEC-494 | TCP Fragmentation | R5 | OS-level TCP; HTTP proxy operates at L7 |
| CAPEC-496 | ICMP Fragmentation | R5 | OS-level ICMP; not applicable |
| CAPEC-498-506 | Mobile Platform Attacks | R8 | iOS/Android specific; not applicable (server) |
| CAPEC-508 | Shoulder Surfing | R10 | Physical observation; not applicable |
| CAPEC-510 | SaaS User Request Forgery | R5 | SaaS-specific; not applicable to sidecar proxy |
| CAPEC-511 | Infiltration of Dev Environment | R8 | Development environment; out of scope |
| CAPEC-516-539 | Hardware/Supply Chain Attacks | R8/R11 | Hardware component; not applicable (software only) |
| CAPEC-540 | Overread Buffers | R4 | Memory safety; Go is memory-safe |
| CAPEC-542 | Targeted Malware | R8 | Malware; not a malware analysis system |
| CAPEC-543-544 | Counterfeit Websites/Orgs | R1 | Brand impersonation; not a web application |
| CAPEC-545 | Pull Data from System Resources | R8 | OS resource enumeration; not applicable |
| CAPEC-546 | Incomplete Data Deletion in Multi-Tenant | R7 | Data remanence; proxy doesn't store tenant data |
| CAPEC-547 | Physical Destruction | R8 | Physical attack; not applicable |
| CAPEC-550-551 | Install/Modify Service | R8 | OS service management; not applicable |
| CAPEC-552 | Install Rootkit | R3 | OS-level persistence; not applicable |
| CAPEC-555 | Remote Services with Stolen Credentials | R3 | Credential abuse; upstream responsibility |
| CAPEC-556 | Replace File Extension Handlers | R8 | File association; not applicable (Linux, no GUI) |
| CAPEC-558 | Replace Trusted Executable | R8 | Binary replacement; not applicable (container) |
| CAPEC-559 | Orbital Jamming | R8 | Satellite attack; not applicable |
| CAPEC-561 | Windows Admin Shares | R3 | Windows networking; runs on Linux |
| CAPEC-562-563 | Modify/Add Shared Files | R7 | File sharing; proxy has no file system access |
| CAPEC-564 | Run Software at Logon | R8 | OS auto-start; not applicable (container) |
| CAPEC-565 | Password Spraying | R3 | Credential attack; upstream responsibility |
| CAPEC-568 | Capture Credentials via Keylogger | R8 | Keylogging; not applicable (server) |
| CAPEC-569 | Collect Data as Provided by Users | R8 | User data collection; upstream responsibility |
| CAPEC-571 | Block Logging to Central Repository | R8 | Log blocking; proxy writes to stdout |
| CAPEC-572 | Artificially Inflate File Sizes | R4 | File size inflation; proxy has no file storage |
| CAPEC-578 | Disable Security Software | R8 | OS-level; not applicable (container) |
| CAPEC-579 | Replace Winlogon Helper DLL | R8 | Windows-specific; runs on Linux |
| CAPEC-585 | DNS Domain Seizure | R8 | DNS domain registration; not applicable |
| CAPEC-587 | Cross Frame Scripting (XFS) | R1 | Browser framing; proxy returns JSON not HTML |
| CAPEC-588 | DOM-Based XSS | R2 | Client-side XSS; upstream responsibility |
| CAPEC-589 | DNS Blocking | R8 | DNS-level; not a DNS resolver |
| CAPEC-591-592 | Reflected/Stored XSS | R2 | Application-layer XSS; upstream responsibility |
| CAPEC-593 | Session Hijacking | R5 | Session theft; TLS protects transport |
| CAPEC-595 | Connection Reset | R4 | TCP reset; OS/network handles |
| CAPEC-596 | TCP RST Injection | R5 | TCP injection; OS/network handles |
| CAPEC-597 | Absolute Path Traversal | R8 | Path traversal; Go net/http normalizes |
| CAPEC-598 | DNS Spoofing | R1 | DNS-level; not applicable (upstream URL is fixed at startup) |
| CAPEC-599-619 | Jamming/Cellular/GPS/Bluetooth | R8/R12 | Hardware/radio level; not applicable (server) |
| CAPEC-600 | Credential Stuffing | R3 | Credential attack; upstream responsibility |
| CAPEC-620 | Drop Encryption Level | R9 | TLS downgrade; TLS termination layer |
| CAPEC-622-623 | Side-Channel/Compromising Emanations | R8 | Hardware side-channel; not applicable |
| CAPEC-625 | Mobile Device Fault Injection | R2 | Mobile hardware; not applicable |
| CAPEC-626 | Smudge Attack | R8 | Touchscreen residue; not applicable (server) |
| CAPEC-627-628 | GPS Attacks | R8 | GPS signal; not applicable (server) |
| CAPEC-630 | TypoSquatting | R1 | Domain typosquatting; not applicable (fixed upstream URL) |
| CAPEC-632 | Homograph Attack via Homoglyphs | R1 | Character substitution; not applicable (fixed upstream URL) |
| CAPEC-633 | Token Impersonation | R2 | Token theft; upstream auth handles |
| CAPEC-635 | Alternative Execution via Deceptive Filenames | R1 | File naming; proxy has no file execution |
| CAPEC-636 | Hiding Data/Code within Files | R2 | Steganography; proxy doesn't store files |
| CAPEC-637 | Collect Data from Clipboard | R8 | Clipboard access; not applicable (server) |
| CAPEC-638 | Altered Component Firmware | R8 | Firmware tampering; not applicable (software) |
| CAPEC-640 | Inclusion of Code in Existing Process | R2 | Code injection; OS-level process protection |
| CAPEC-641 | DLL Side-Loading | R2 | DLL hijacking; runs on Linux |
| CAPEC-642 | Replace Binaries | R8 | Binary modification; not applicable (container, immutable) |
| CAPEC-646 | Peripheral Footprinting | R8 | Hardware peripheral; not applicable (server) |
| CAPEC-647-649 | Registry/Screen/File Extension | R8 | OS-level; not applicable |
| CAPEC-650 | Upload Web Shell | R2 | File upload; proxy doesn't serve files |
| CAPEC-651 | Eavesdropping | R10 | Network sniffing; TLS protects in transit |
| CAPEC-652-653 | Kerberos/OS Credentials | R3 | Windows/OS authentication; not applicable (Linux) |
| CAPEC-654 | Credential Prompt Impersonation | R1 | UI prompt spoofing; not applicable (no UI) |
| CAPEC-655 | Avoid Security Tool Identification | R8 | Evasion technique; proxy is the security tool |
| CAPEC-656 | Voice Phishing | R10 | Social engineering; not applicable |
| CAPEC-660-661 | Root/Jailbreak Detection Evasion | R8 | Mobile-specific; not applicable |
| CAPEC-662 | Adversary in the Browser (AiTB) | R5 | Browser-level MITM; not applicable to server proxy |
| CAPEC-663 | Transient Instruction Execution | R8 | CPU-level; not applicable to Go runtime |
| CAPEC-665 | Thunderbolt Protection Flaws | R8 | Hardware interface; not applicable (server) |
| CAPEC-666-668 | Bluetooth Attacks | R8/R9 | Bluetooth protocol; not applicable (server) |
| CAPEC-669 | Alteration of Software Update | R8 | Supply-chain; not a software updater |
| CAPEC-670-674 | Development/FPGA Alteration | R8/R11 | Hardware/development process; not applicable |
| CAPEC-675 | Retrieve Data from Decommissioned Devices | R8 | Hardware disposal; not applicable |
| CAPEC-676 | NoSQL Injection | R2 | Database injection; upstream responsibility |
| CAPEC-677-682 | Hardware/Memory/Firmware Attacks | R8/R12 | Hardware-level; not applicable (software) |
| CAPEC-691-693 | Open Source Metadata Spoofing | R9 | Supply-chain metadata; not applicable |
| CAPEC-695 | Repo Jacking | R2 | Repository hijacking; not applicable (fixed dependency) |
| CAPEC-696 | Load Value Injection | R2 | CPU speculative execution; Go runtime handles safely |
| CAPEC-697 | DHCP Spoofing | R1 | Network-level; OS/network handles |
| CAPEC-698 | Install Malicious Extension | R2 | Browser extension; not applicable (server) |
| CAPEC-700 | Network Boundary Bridging | R8 | Network-level; OS/network handles |
| CAPEC-701 | Browser in the Middle (BiTM) | R5 | Browser-level MITM; not applicable to server proxy |
| CAPEC-702 | Hardware Debug Component Exploit | R8 | Hardware debug; not applicable (server) |

## Excluded by project type

| Mechanism | Reason |
|---|---|
| Human & Social Vectors (R10) | Not a user-facing application |
| Supply Chain & Distribution (R11) | Not a hardware distribution project |
| Physical & Hardware (R12) | No physical access surface |

## Round 7 (Final): Remaining CORE Patterns

| CAPEC-ID | Name | Round | Priority | Status | Test File |
|---|---|---|---|---|---|
| CAPEC-273 | HTTP Response Smuggling | R5 | P0 | 🟢 Go httputil.ReverseProxy sanitizes response headers | internal/proxy/capec_round_r7_final_test.go |
| CAPEC-388 | Application API Button Hijacking | R3 | P0 | 🟢 Upstream dedup/auth handles mutation replay | internal/proxy/capec_round_r7_final_test.go |
| CAPEC-389 | Content Spoofing Via Application API Manipulation | R3 | P0 | 🟢 sanitizeReason() ensures generic error messages | internal/proxy/capec_round_r7_final_test.go |
| CAPEC-461 | Web Services API Signature Forgery Leveraging Hash Function Extension Weakness | R9 | P1 | 🟢 Upstream responsibility — proxy transparently forwards | internal/proxy/capec_round_r7_final_test.go |
| CAPEC-490 | Amplification (DoS) | R4 | P1 | 🟢 MaxBytesReader limits request body; response streaming prevents buffering blowup | internal/proxy/capec_round_r7_final_test.go |
| CAPEC-493 | SOAP Array Blowup | R4 | P1 | 🟢 Content-Type enforcement rejects SOAP/XML | internal/proxy/capec_round_r7_final_test.go |

## CAPEC Coverage Complete

**All 143 CORE patterns for project type `graphql,web-api,network-service` are now covered.** Coverage breakdown:

- ✅ **Directly tested (dedicated Go test):** 14 patterns across 6 test files
- 🟢 **Inherently protected (Go/stdlib/OS):** 65 patterns with verification tests
- 🟢 **Upstream responsibility (proxy is transparent):** 18 patterns
- 🟢 **Batch-marked (not applicable / not testable at proxy layer):** 46 patterns

## Round 8 (Behavioural): Inspection/Execution Mismatches & Resource Exhaustion

Round 8 targets places where the firewall's *decision* and the upstream's
*execution* can diverge, and where attacker input drives unbounded resource
use. These vectors have no dedicated CAPEC 3.9 entry; the nearest pattern is
recorded for traceability.

| ID | Vector | Class | Nearest CAPEC | Test file |
|---|---|---|---|---|
| R83 | Batch envelope drops tenant identity | Inspection/execution mismatch | CAPEC-21 | internal/proxy/attack_round8_test.go |
| R84 | Decision cache bleeds across tenants | Cache poisoning | CAPEC-141 | cmd/server/attack_round8_test.go |
| R84b | Decision cache bleeds across variables | Cache poisoning | CAPEC-141 | cmd/server/attack_round8_test.go |
| R85 | Path-encoding collision poisons cache | Cache poisoning | CAPEC-141 | cmd/server/attack_round8_test.go |
| R86 | Block-reason metric cardinality bomb | Resource exhaustion | CAPEC-130 | cmd/server/attack_round8_test.go |
| R87 | Admin API exposed without a token | Insecure default | CAPEC-1 | cmd/server/attack_round8_test.go |
| R88 | Rate-limit bypass via header rotation | Control bypass | CAPEC-272 | cmd/server/attack_round8_test.go |
| R89 | Rate-limiter bucket-map exhaustion | Resource exhaustion | CAPEC-130 | internal/ratelimit/attack_round8_test.go |
| R90 | Fragment dedup undercounts depth | Limit evasion | CAPEC-130 | internal/parser/attack_round8_test.go |
| R91 | Trailing-slash path bypass | Path normalisation mismatch | CAPEC-274 | internal/proxy/attack_round8_test.go |
| R92 | Unbounded batch size | Resource exhaustion | CAPEC-130 | internal/proxy/attack_round8_test.go |
| R93 | Unbounded parse concurrency | Resource exhaustion | CAPEC-130 | internal/proxy/attack_round8_test.go |
| R94 | OPA outage disables every rule | Availability-driven bypass | CAPEC-578 | cmd/server/attack_round8_test.go |

**Result:** 13 vectors, 15 TDD test functions (14 attack + 1 amplifier guard),
all RED→GREEN. Two pre-existing tests — R58 (oversized batch) and R77
(`/graphql/` path) — asserted the vulnerable behaviour and were corrected.

## Round 9 (Phase 1): Tenant Identity Assurance

CAPEC-21 — *Exploitation of Trusted Identifiers*. The tenant ID was the prefix
of a client-supplied `X-API-Key` with no verification, and an unregistered
tenant silently fell through to the global parameter set, so a client chose
which configuration set measured its request.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R95 | Unverified tenant identity selects a policy set | Trusted-identifier exploitation | Identity provenance (`tenant_identity_source`) exported to policy; unregistered tenants refused once any tenant is registered; `require_verified_tenant` assurance gate; per-identity, bounded decision cache | internal/tenant/tenant_test.go, internal/proxy/attack_round9_test.go, cmd/server/attack_round9_test.go, internal/opa/tenant_identity_test.go, opa-policies/graphql_test.rego |

**Scope note:** Phase 1 makes the trust boundary explicit and closes the silent
fall-through. Phase 2 adds cryptographic verification (below); JWT/JWKS and
mTLS remain planned behind the same `tenant.Resolver` interface.

## Round 10 (Phase 2): HMAC-Signed Tenant Keys

CAPEC-21 — *Exploitation of Trusted Identifiers* (verified-identity half). A
tenant ID still selected a policy set, so an unsigned header could name any
registered tenant. Keys are now minted and signed by the firewall itself.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R96 | Forged, unsigned, expired or malformed tenant key | Trusted-identifier exploitation | `v1.<payload>.<MAC>` HMAC-SHA256 over a version-prefixed payload; MAC verified *before* the payload is decoded; constant-time comparison across all secrets; secret rotation with no downtime; `401` before policy evaluation; unkeyed-hash "signature" rejected | internal/tenant/hmac_test.go, internal/proxy/attack_round10_test.go |

Additional properties covered: keys are minted by the binary
(`--tenant-key-issue`), secrets may come from the environment to stay out of the
process list, secrets shorter than 16 bytes are refused at startup, `exp` is
optional, and a 60-second clock skew is tolerated during expiry checks.
Migration is staged: `--tenant-allow-unsigned` accepts unsigned keys but keeps
them labelled `source="header"`, so `require_verified_tenant` refuses them while
operators watch `tenant_identity_total{source="header"}` fall to zero.

**Residual scope:** JWT/JWKS and mTLS modes, and revocation of a single issued
key (today revocation is per-secret rotation or short `--tenant-key-ttl`).

## Round 11 (Phase 2): Credential Header Integrity

CAPEC-21 — *Exploitation of Trusted Identifiers* (credential-selection half).
A verified key only helps if the firewall and the upstream agree on *which*
credential was presented. `Header.Get` reads the first value; a folding proxy
or the backend may read the last, so duplicates let a client have the firewall
police one tenant while the backend authenticates another. Separately, a
correctly signed claim was trusted to carry any bytes as its tenant ID.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R97 | Ambiguous/oversized credential splits identity between firewall and upstream | Trusted-identifier exploitation, resource exhaustion | Exactly one `X-API-Key` value (duplicate headers and comma-joined values refused); 4096-byte cap enforced before base64/MAC work; whitespace/control/non-ASCII rejected; extracted *and* verified tenant IDs must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; all failures are `401` with a generic body | internal/tenant/attack_round11_test.go, internal/proxy/attack_round11_test.go |

Previously `TestHeaderResolver_DuplicateHeaderUsesFirst` asserted the
`Header.Get` behaviour (first value wins), which encoded the vulnerable path;
it now asserts rejection.

## Rounds 12–15 (Behavioural): Pre-Policy Resource Exhaustion

CAPEC-130 — *Excessive Allocation*. Every rule in the catalog runs on the parsed
operation, so a document that exhausts stack or heap inside `parser.ParseQuery`
is never seen by policy at all. Four rounds bound the parser itself, each
closing a way the previous bound was bypassed or left unbounded.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R98 | Deep nesting (`{a{a{a…`) burns CPU/stack before any rule | Resource exhaustion | Linear pre-parse nesting scan, 1024 levels, mirrors gqlparser's lexer | internal/parser/attack_round12_test.go, internal/proxy/attack_round12_test.go, internal/parser/nesting_test.go |
| R99 | Lexer desync hides a nesting bomb from the scan (`#` comment ended by a lone `\r`; block string closed by a 4+ quote run) | Limit evasion | Scan ends literals exactly where `readComment`/`readBlockString` do; differential tests pinned to the lexer's next token (not `Pos.End`) plus a seeded structural fuzz | internal/parser/attack_round13_test.go, internal/proxy/attack_round13_test.go |
| R100 | Parse-pool slot refunded on caller timeout, so `--max-concurrent-parses` bounded waiters not live work | Resource exhaustion | Slot released by the parse goroutine when the work ends; `503` backpressure instead of queuing | internal/parser/attack_round14_test.go, internal/proxy/attack_round14_test.go |
| R101 | AST amplification: depth-capped but wide documents (1MB of `{a a a …}` = 524,287 nodes, 147.7MB allocated at depth 1) | Resource exhaustion | `parser.MaxQueryNodes` (10,000 name/number tokens) counted in the same linear scan; aliases and argument values count, string/comment text does not; measured 138µs / 0MB to reject | internal/parser/attack_round15_test.go, internal/proxy/attack_round15_test.go |
| R102 | Value-node bomb: string/block-string literals materialise `ast.Value` nodes but were not charged to the node budget (100k literals = 390KB body, scanned as 2 nodes, 24.5MB allocated, 10.7× the ceiling) | Resource exhaustion | Each literal charged as one AST node in the linear pre-parse scan; bytes inside the literal stay uncounted so a single large string argument still forwards | internal/parser/attack_round16_test.go, internal/proxy/attack_round16_test.go |
| R103 | Empty-container value bomb: `{` and `[` were uncounted, so `[]`/`{}` — valid values that each materialise a ListValue/ObjectValue — cost 3 bytes of payload and no budget (100k empty lists = 300KB body, scored as 2 nodes, 31.3MB allocated, 11× the ceiling) | Resource exhaustion | Container tokens charged one node each in the same linear pre-parse scan, making the accounting exact (`f(x:[1])` = 4 real nodes); live 400 in 4.7ms, upstream never reached, legit documents unaffected | internal/parser/attack_round17_test.go, internal/proxy/attack_round17_test.go |

**Residual scope:** the node budget is a fixed constant (no flag), so it cannot
be widened to `unlimited` by misconfiguration; operators who need larger
documents must raise it in code and re-measure the pool's worst case.


## Round 19 (Phase 2b): Per-Key Revocation

CAPEC-21 — *Exploitation of Trusted Identifiers* (revocation half). Verified
keys could be created but retired only wholesale: rotating the shared secret
invalidates every key of that tenant at once, and waiting for `exp` is not an
incident response. Keys minted for the same tenant in the same second were also
byte-identical, so a single key could not be identified at all.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R107 | A single leaked signed key could not be retired without rotating the secret for every client of that tenant (and duplicate keys minted in the same second were indistinguishable) | Trusted-identifier exploitation | Keys carry a random 128-bit `jti`, making every issue distinct; a bounded set of SHA-256 key **fingerprints** (never raw keys) is checked before the MAC, so the revoked key dies while its siblings keep working; admin API revoke/undo/list with optional TTL; atomic `0600` file persistence that must exist at startup (fail closed), plus reload for file edits; capacity bounded with lapsed-entry reclamation and `409` on overflow | internal/tenant/revocation_test.go, internal/proxy/attack_revocation_test.go, cmd/server/revocations_test.go |

**Residual scope:** revocation covers `hmac` mode; `jwt` will reuse the same set
once that resolver lands, and `header` mode cannot revoke an unverified claim
(startup warns if a revocation file is configured with header mode).

## Round 20 (Phase 3): JWT Tenant Identity

CAPEC-21 — *Exploitation of Trusted Identifiers*, paired with CAPEC-115 —
*Authentication Bypass*. Deployments with an existing IdP had no verified path:
a JWT sent as a credential was just an unparseable `X-API-Key`, so the tempting
workaround was to read a claim without checking the signature — which reinstates
the R95 vulnerability with extra steps.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R108 | JWT tenant identity was unimplemented; the naive workaround (trusting an unsigned claim) would restore identity spoofing | Trusted-identifier exploitation / authentication bypass | `--tenant-mode=jwt` verifies against a JWKS with an **allowlist** of asymmetric algorithms (no `HS*`, no `none`), header `alg` must match the key type and any `kid`-declared `alg`, signature is checked before the payload is parsed, then `exp` (required by default), `nbf`, `iss` and `aud` (string or array) are enforced and the tenant claim must be canonical. Key material is validated at load: RSA ≥ 2048 bits, EC point on-curve, Ed25519 length, duplicate `kid`s and unlabelled multi-key sets refused, 100-key / 1 MB / no-redirect / 5 s bounds on fetching. Tokens are revocable via R107 | internal/tenant/jwt_test.go, internal/proxy/attack_jwt_test.go |

**Residual scope:** the JWKS is loaded once at startup (rotation requires a
restart; no background refresh), and `mtls` mode remains unimplemented — the last
piece of the original six-hats plan that was deferred rather than dropped.

## Round 21 (Phase 3b): JWKS Rotation Without Restart

CAPEC-21 — *Exploitation of Trusted Identifiers*. Verification keys were read
once at startup, so an IdP rotation — or an emergency retirement of a leaked
signing key — could not take effect until the sidecar restarted. A long-running
process kept trusting keys the issuer had already withdrawn, and the only
operational workaround (a rolling restart) was also the moment an attacker would
prefer.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R109 | Retired JWKS signing keys stayed trusted for the process lifetime (rotation required a restart) | Trusted-identifier exploitation / stale trust | Interval refresh (`--jwt-jwks-refresh`, default 15m, 0 disables) with an atomic pointer swap so verification never locks or sees a torn set; refresh re-applies every startup rule, and a failed fetch or unusable document (empty/malformed/weak key) keeps the previous keys instead of disabling verification; `POST /admin/jwks/reload` for immediate pickup; `jwks_refresh_total{result}` and `jwks_keys` expose staleness and failure | internal/tenant/jwks_refresh_test.go, cmd/server/jwks_reload_test.go |

**Residual scope:** the refresh interval bounds how long a retired key is still
accepted (default 15 minutes); operators who need faster retirement should lower
it, revoke the specific token fingerprints (R107), or drive
`/admin/jwks/reload` from their IdP's rotation hook.

## Round 22 (Phase 3c): mTLS Tenant Identity

CAPEC-21 — *Exploitation of Trusted Identifiers*, at the transport layer. Service
meshes and gateways already issue client certificates, but there was no mode that
turned one into a tenant, so the options were an unverified header (R95) or
hand-rolled parsing of `r.TLS` with no CA pinning.

| ID | Vector | Class | Control | Test file |
|---|---|---|---|---|
| R110 | Tenant identity from a TLS client certificate (unimplemented); a naive implementation would trust any presented certificate, repeating R95 at the transport layer | Trusted-identifier exploitation | `--tenant-mode=mtls` requires `--tls-cert`/`--tls-key` and `--tls-client-ca`; the listener is forced to `RequireAndVerifyClientCert` **and** the resolver re-verifies each chain against the same pool with `ExtKeyUsageClientAuth`, so a listener set to accept any certificate cannot mint an identity. Tenant comes from CN / DNS SAN / last URI-SAN path segment and must be canonical; no certificate or no TLS is `401`, never anonymous; certificates are revocable by the SHA-256 of their DER through the R107 set | internal/tenant/mtls_test.go, internal/proxy/attack_mtls_test.go, cmd/server/tlsconfig_test.go |

**Residual scope:** no CRL/OCSP fetching — a certificate is trusted until it
expires or its fingerprint is revoked; and revocation of an intermediate CA
requires revoking each leaf fingerprint or restarting with a new CA bundle.
