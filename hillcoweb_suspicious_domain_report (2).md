Network Traffic Analysis Suspicious Domain Contact (\`hillcoweb.com\`)

File analyzed: \`capture.pcap\`

Date analyzed: (13-08-2025)

Analyst: (Opasina mubarak dolapo)

1\) Executive Summary

A Windows client on the 10.6.13.0/24 LAN resolved and established an
HTTPS session with a suspicious domain, \`hillcoweb.com\`
(67.217.228.199). The activity followed a typical pattern: internal DNS
lookup â†' TCP handshake â†' TLS-encrypted session. Given the domainâ€™s
suspicious reputation, this traffic should be treated as potentially
malicious (phishing/C2).

2\) Environment Overview (from pcap)

\- LAN segment: \`10.6.13.0/24\`

\- Domain: \`massfriction.com\`

\- Active Directory DC: \`10.6.13.3\` (\`WIN-DQL4WFWJXQ4\`)

\- AD NetBIOS name: \`MASSFRICTION\`

\- Gateway: \`10.6.13.1\`

\- Broadcast: \`10.6.13.255\`

3\) Infected Client Identity

\| Attribute \| Value \|

\|\-\-\-\-\-\-\-\-\-\--:\|\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--\|

\| IP \| \`10.6.13.133\` \|

\| MAC \| \`24:77:03:ac:97:df\` \|

\| Hostname \| \`DESKTOP-5AVE44C\` \|

\| Username \| \`rgaines\` \|

How identified:

\- IP Source of DNS query to internal resolver for \`hillcoweb.com\`.

\- MAC Observed in ARP packets from \`10.6.13.133\`.

\- Hostname Seen in NetBIOS/Browser announcements from the client
(\`DESKTOP-5AVE44C\`).

\- Username Extracted from Kerberos/NTLM authentication traffic
(\`rgaines\`).

4\) Indicators of Compromise (IOCs)

\- Domain: \`hillcoweb.com\`

\- Resolved IP: \`67.217.228.199\`

\- Internal DNS resolver:\*\* \`10.6.13.3\`

\- Client: \`10.6.13.133\` / \`DESKTOP-5AVE44C\` / \`24:77:03:ac:97:df\`
/ user \`rgaines\`

5\) Timeline of Key Events (from pcap)

1\. DNS Query \`10.6.13.133 â†' 10.6.13.3\` asking for \`hillcoweb.com\`
(A record).

2\. DNS Response \`10.6.13.3 â†' 10.6.13.133\` with \`67.217.228.199\`.

3\. TCP Handshake \`10.6.13.133 â†" 67.217.228.199\` (SYN, SYN/ACK, ACK)
on port 443.

4\. TLS/HTTPS Encrypted session established; payload not visible without
keys.

6\) Wireshark Filters Used

\- Find the DNS resolution:

wireshark

dns && frame contains \"hillcoweb.com\"

\- Follow the external connection:

wireshark

ip.addr == 67.217.228.199

\- Show TLS SNI / server name (if present):

wireshark

tls.handshake.extensions_server_name

\- Confirm client MAC via ARP:

wireshark

arp && arp.src.proto_ipv4 == 10.6.13.133

\- Extract hostname:

wireshark

nbns \|\| llmnr \|\| dhcp \|\| smb

\- Extract username (Kerberos/NTLM):\*\*

wireshark

kerberos.CNameString \|\| ntlmssp

7\) Assessment

This traffic represents contact with a domain of concern. While
encrypted HTTPS prevents content inspection, the metadata (DNS
resolution, subsequent TLS session) confirms communication with a
suspicious external endpoint. Treat as a potential \*\*phishing or
C2\*\* event pending endpoint triage.

8\) Recommendations

\- Block\`hillcoweb.com\` and \`67.217.228.199\` at DNS and network
egress controls.

\- Isolate & scan the client \`10.6.13.133\` for malware; review
autoruns, scheduled tasks, and browser history.

\- Hunt for additional connections to the same IP/domain across logs and
PCAPs.

\- Integrate TI (threat intelligence) into DNS to prevent resolution of
known-bad domains.

\- Enable SSL/TLS inspection (where policy allows) or deploy endpoint
SSL key logging for deep packet inspection during incident response.

Prepared for educational SOC/DFIR portfolio use.

Evidence Screenshots

1\. DNS Query to Suspicious Domain

Filter used:

dns.qry.name == \"hillcoweb.com\"

2\. Username Discovery (Kerberos/NTLMSSP)

Filter used:

kerberos.CNameString \|\| ntlmssp.auth.username

\### 3. MAC Address from ARP

Filter used:

arp && arp.src.proto_ipv4 == 10.6.13.133
