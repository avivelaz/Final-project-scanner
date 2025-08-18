#!/bin/bash

# Global variable to store scan results
scan_results=""

# -------------------------------
# Write Report Header
# -------------------------------
write_header() {
    local target=$1
    echo " === "
    echo "   Networking Security Scan Report   "
    echo " === "
    echo ""
    echo "Target: $target"
    echo ""
}

# -------------------------------
# Scan Open Ports
# -------------------------------
write_ports_section() {
    local target=$1
    echo " === "
    echo "   Open Ports & Detected Services   "
    echo " === "

    # Run nmap and filter only open ports
    scan_results=$(nmap -sV --script vuln "$target")
    echo "$scan_results" | grep "open" || echo "No open ports found."
    echo ""
}

# -------------------------------
# Query NVD for CVEs
# -------------------------------
query_nvd() {
    local product="$1"
    local version="$2"
    echo ""
    echo "Querying NVD for vulnerabilities in: $product $version..."

    local search_query
    search_query=$(echo "$product $version" | sed 's/ /%20/g')
    local start_index=0
    local results_per_page=200

    while : ; do
        local nvd_api_url="https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${search_query}&resultsPerPage=${results_per_page}&startIndex=${start_index}"
        local vulnerabilities_json
        vulnerabilities_json=$(curl -s "$nvd_api_url")

        if [[ -z "$vulnerabilities_json" ]]; then
            echo " [!] Error: Failed to fetch data from NVD."
            return
        fi

        if echo "$vulnerabilities_json" | jq -e '.message' &>/dev/null; then
            echo " [!] NVD API Error: $(echo "$vulnerabilities_json" | jq -r '.message')"
            return
        fi

        local vuln_count
        vuln_count=$(echo "$vulnerabilities_json" | jq '.vulnerabilities | length')
        if [[ $vuln_count -eq 0 && $start_index -eq 0 ]]; then
            echo " [+] No vulnerabilities found in NVD for this keyword search."
            return
        fi

        # Print found vulnerabilities
        echo "$vulnerabilities_json" | jq -r '
            .vulnerabilities[] |
            " CVE ID: \(.cve.id)\n Description: \((.cve.descriptions[] | select(.lang==\"en\")).value | gsub("\n"; " "))\n Severity: \(.cve.metrics.cvssMetricV31[0].cvssData.baseSeverity // .cve.metrics.cvssMetricV2[0].cvssData.baseSeverity // "N/A")\n---"
        '

        # Pagination check
        local total_results
        total_results=$(echo "$vulnerabilities_json" | jq '.totalResults')
        start_index=$((start_index + results_per_page))
        if [[ $start_index -ge $total_results ]]; then
            break
        fi
    done
}

# -------------------------------
# Vulnerabilities Section
# -------------------------------
write_vulns_section() {
    local output_file=$1
    echo " === "
    echo "   Potential Vulnerabilities Identified   "
    echo " === "

    echo "High-Confidence NSE Vulnerabilities:"
    echo "$scan_results" | grep -i "Vulnerable" || echo "No high-confidence vulnerabilities found."
    echo ""

    echo "Version-based vulnerability checks:"
    echo "$scan_results" | while IFS= read -r line; do
        if [[ "$line" =~ ([A-Za-z0-9._-]+)[[:space:]]+([0-9A-Za-z._-]+) ]]; then
            product_name="${BASH_REMATCH[1]}"
            product_version="${BASH_REMATCH[2]}"

            # Known CVE cases
            case "$line" in
                *"Apache httpd 2.4.49"*) echo "Known vuln: Apache 2.4.49 - CVE-2021-41773" ;;
                *"ProFTPD 1.3.5"*) echo "Known vuln: ProFTPD 1.3.5 - CVE-2015-3306" ;;
                *"OpenSSH 7.2p2"*) echo "Potential vuln: OpenSSH 7.2p2 - CVE-2016-0777" ;;
                *"vsftpd 2.3.4"*) echo "Known vuln: vsftpd 2.3.4 - CVE-2011-2523" ;;
                *"nginx 1.14.0"*) echo "Known vuln: nginx 1.14.0 - CVE-2019-9511" ;;
                *"nginx 1.6.2"*) echo "Known vuln: nginx 1.6.2 - CVE-2017-7529" ;;
                *"MySQL 5.7.21"*) echo "Potential vuln: MySQL 5.7.21 - Multiple CVEs" ;;
                *"MySQL 5.5.20"*) echo "Known vuln: MySQL 5.5.20 - CVE-2012-2122" ;;
                *"Microsoft IIS 6.0"*) echo "Known vuln: Microsoft IIS 6.0 - CVE-2015-1635" ;;
                *"Microsoft IIS 7.5"*) echo "Known vuln: Microsoft IIS 7.5 - CVE-2015-1635" ;;
                *"OpenSSL 1.0.1"*) echo "Known vuln: OpenSSL 1.0.1 - CVE-2014-0160" ;;
                *"OpenSSL 1.0.2"*) echo "Potential vuln: OpenSSL 1.0.2 - CVE-2016-2107" ;;
                *"MariaDB 10.1.37"*) echo "Known vuln: MariaDB 10.1.37 - CVE-2019-2737" ;;
                *"PHP 5.6"*) echo "Known vuln: PHP 5.6 - CVE-2019-11043" ;;
                *"PHP 7.0"*) echo "Known vuln: PHP 7.0 - End of life" ;;
                *"Exim 4.87"*) echo "Known vuln: Exim 4.87 - CVE-2019-10149" ;;
                *"Sendmail 8.14.3"*) echo "Known vuln: Sendmail 8.14.3 - multiple CVEs" ;;
                *"Postfix 2.9.6"*) echo "Potential vuln: Postfix 2.9.6 - CVE-2015-7704" ;;
                *"Bind 9.8.2"*) echo "Known vuln: Bind 9.8.2 - CVE-2012-1667" ;;
                *"Bind 9.10.3"*) echo "Known vuln: Bind 9.10.3 - CVE-2016-1285" ;;
            esac

            # Query NVD dynamically
            query_nvd "$product_name" "$product_version" >> "$output_file"
        fi
    done <<< "$scan_results"
    echo ""
}

# -------------------------------
# Recommendations
# -------------------------------
write_recs_section() {
    echo " === "
    echo "  Recommendations  "
    echo " === "
    echo "1. Update all software to the latest versions"
    echo "2. Change all default credentials immediately"
    echo "3. Implement a properly configured firewall"
    echo ""
}

# -------------------------------
# Footer
# -------------------------------
write_footer_section() {
    echo " === "
    echo "End of Report"
    echo "Generated on: $(date)"
    echo " === "
}

# -------------------------------
# Main
# -------------------------------
main() {
    if [ $# -ne 1 ]; then
        echo "Usage: $0 <target_ip_hostname>" >&2
        exit 1
    fi

    local target=$1
    local output_file="report.txt"

    write_header "$target" > "$output_file"
    write_ports_section "$target" >> "$output_file"
    write_vulns_section "$output_file" >> "$output_file"
    write_recs_section >> "$output_file"
    write_footer_section >> "$output_file"

    echo "Report generated successfully in $output_file"
}

main "$@"
