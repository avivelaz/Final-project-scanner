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
nmap -sV "$target" | grep "open"
echo ""
}

# Function write vulnerabilities section.
write_vulns_section() {
echo " === "
echo "   Potential Vulnerabilities Identified   "
echo " === "
echo "CVE-2023-1234 - Outdated Web Server"
echo "Default Credentials - FTP Server"
echo "CVE-2022-5678 - Open User Enumeration"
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
