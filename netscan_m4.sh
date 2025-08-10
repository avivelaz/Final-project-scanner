#!/bin/bash

# Function write the report header with target information.
write_header() {
local target=$1
echo " === "
echo "   Networking Security Scan Report   "
echo " === "
echo ""
echo "Target: $target"
echo ""
}

# Function write on open ports sections.
write_ports_section() {
local target=$1
echo " === "
echo "   Open Ports & Detected Services   "
echo " === "
# Run nmap and filter on only open ports.
nmap -sV --script vuln "$target" | grep "open"
echo ""
}

# Function write vulnerabilities section.
write_vulns_section() {
echo " === "
echo "   Potential Vulnerabilities Identified   "
echo " === "

# Strategy A: grep for "Vulnerable"
echo "High-Confidence NSE Vulnerabilities:"
echo "$scan_results" | grep -i "Vulnerable" || echo "No high-confidence vulnerabilities found."
echo ""

# Strategy B: version-based checks
echo "Version-based vulnerability checks:"
echo "$scan_results" | while IFS= read -r line; do
case "$line" in
*"Apache httpd 2.4.49"*)
echo "Know vulnerability: Apache 2.4.49 detected -Path Traversal CVE-2021-41773"
;;
*"ProFTPD 1.3.5"*)
echo "Know vulnerability: ProFTPD 1.3.5 detected -Backdoor CVE-2015-3306"
;;
*"OpenSSH 7.2p2"*)
echo "Potential vulnerability: OpenSSH 7.2p2 detected -Check for CVE-2016-0777"
;;
*"vsftpd 2.3.4"*)
echo "Know vulnerability: vsftpd 2.3.4 detected -Backdoor CVE-2011-2523"
;;
*"nginx 1.14.0"*)
echo "Know vulnerability: nginx 1.14.0 detected -HTTP/2 DoS CVE-2019-9511"
;;
*"nginx 1.6.2"*)
echo "Known vulnerability: nginx 1.6.2 detected — Memory corruption CVE-2017-7529"
;;
*"MySQL 5.7.21"*)
echo "Potential vulnerability: MySQL 5.7.21 detected -Multiple vulnerabilities, check CVEs"
;;
*"MySQL 5.5.20"*)
echo "Known vulnerability: MySQL 5.5.20 detected — Privilege escalation CVE-2012-2122"
;;
*"Microsoft IIS 6.0"*)
echo "Know vulnerability: Microsoft IIS 6.0 detected -Multiple vulnerabilities, including CVE-2015-1635"
;;
*"Microsoft IIS 7.5"*)
echo "Known vulnerability: Microsoft IIS 7.5 detected — DoS CVE-2015-1635"
;;
*"OpenSSL 1.0.1"*)
echo "Know vulnerability: OpenSSL 1.0.1 detected -Heartbleed CVE-2014-0160"
;;
*"OpenSSL 1.0.2"*)
echo "Potential vulnerability: OpenSSL 1.0.2 detected — multiple CVEs including CVE-2016-2107"
;;
*"MariaDB 10.1.37"*)
echo "Known vulnerability: MariaDB 10.1.37 detected — CVE-2019-2737"
;;
*"PHP 5.6"*)
echo "Known vulnerability: PHP 5.6 detected — End of life, multiple CVEs including CVE-2019-11043"
;;
*"PHP 7.0"*)
echo "Known vulnerability: PHP 7.0 detected — End of life, multiple CVEs"
;;
*"Exim 4.87"*)
echo "Known vulnerability: Exim 4.87 detected — RCE CVE-2019-10149"
;;
*"Sendmail 8.14.3"*)
echo "Known vulnerability: Sendmail 8.14.3 detected — multiple CVEs"
;;
*"Postfix 2.9.6"*)
echo "Potential vulnerability: Postfix 2.9.6 detected — check CVE-2015-7704"
;;
*"Bind 9.8.2"*)
echo "Known vulnerability: Bind 9.8.2 detected — DoS CVE-2012-1667"
;;
*"Bind 9.10.3"*)
echo "Known vulnerability: Bind 9.10.3 detected — RCE CVE-2016-1285"
;;
esac
done
echo ""
}

# Function write recommendations section.
write_recs_section() {
echo " === "
echo "  Recommendations  "
echo " === "
echo "1. Update all software on the newest versions"
echo "2. Change all default credentials immediately"
echo "3. Implement and configure a propertly firewall"
echo ""
}

# Function to write footer section.
write_footer_section() {
echo " === "
echo "End of Report"
echo "Generated on: $(date)"
echo " === "
}

# Main function control flow of the script.
main() {
if [ $# -ne 1 ]; then
echo "usage: $0 <target_ip_hostname>" >&2
exit 1
fi

local target=$1
local output_file="report.txt"

# Overwritting with header
write_header "$target" > "$output_file"

# Append other sections
write_ports_section "$target"  >> "$output_file"
write_vulns_section >> "$output_file"
write_recs_section >> "$output_file"
write_footer_section >> "$output_file"

echo "Report generate successfully in $output_file"
}

# Kick off the script
main "$@"
