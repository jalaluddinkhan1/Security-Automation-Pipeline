// Neo4j Queries for Security Pipeline
// Run these in Neo4j Browser at http://localhost:7474

// ==================== ATTACK PATH VISUALIZATION ====================

// Find all attack paths from CVEs to devices
MATCH path = (c:CVE)-[:AFFECTS]->(d:Device)
WHERE c.cvss_score > 8.0
RETURN path
LIMIT 50;

// Find critical vulnerabilities affecting firewalls
MATCH (d:Device)-[:VULNERABLE_TO]->(c:CVE)
WHERE d.type = 'firewall' AND c.cvss_score >= 9.0
RETURN d.hostname, c.id, c.cvss_score, c.cvss_severity
ORDER BY c.cvss_score DESC;

// Find devices with most vulnerabilities
MATCH (d:Device)-[r:VULNERABLE_TO]->(c:CVE)
RETURN d.hostname, d.ip, d.vendor, count(c) as vuln_count, avg(c.cvss_score) as avg_cvss
ORDER BY vuln_count DESC
LIMIT 20;

// ==================== RISK ANALYSIS ====================

// Calculate total risk score per device
MATCH (d:Device)-[r:VULNERABLE_TO]->(c:CVE)
RETURN d.hostname, 
       count(c) as vulnerability_count,
       max(c.cvss_score) as max_cvss,
       avg(c.cvss_score) as avg_cvss,
       sum(r.risk_score) as total_risk_score
ORDER BY total_risk_score DESC;

// Find devices with exploit-available CVEs
MATCH (d:Device)-[:VULNERABLE_TO]->(c:CVE)
WHERE c.exploit_available = true
RETURN d.hostname, d.ip, collect(c.id) as exploitable_cves
ORDER BY size(collect(c.id)) DESC;

// ==================== NETWORK TOPOLOGY ====================

// Create network connections (if you have network data)
// MATCH (d1:Device)-[:CONNECTED_TO]->(d2:Device)
// RETURN d1, d2;

// Find attack paths through network
// MATCH path = (attacker:ThreatActor)-[:TARGETS]->(c:CVE)-[:AFFECTS]->(d:Device)-[:CONNECTED_TO]->(network:Network)
// WHERE c.cvss_score > 8.0
// RETURN path
// LIMIT 100;

// ==================== PATCH PRIORITIZATION ====================

// Devices that need patching most urgently
MATCH (d:Device)-[r:VULNERABLE_TO]->(c:CVE)
WHERE c.cvss_score >= 7.0
WITH d, collect({cve: c.id, score: c.cvss_score, exploit: c.exploit_available}) as vulns
RETURN d.hostname, 
       d.vendor,
       d.product,
       d.version,
       size(vulns) as critical_vulns,
       [v in vulns WHERE v.exploit = true | v.cve] as exploitable_cves
ORDER BY size(vulns) DESC, size([v in vulns WHERE v.exploit = true | v]) DESC;

// ==================== STATISTICS ====================

// Overall statistics
MATCH (c:CVE)
WITH count(c) as total_cves
MATCH (d:Device)
WITH total_cves, count(d) as total_devices
MATCH (d:Device)-[:VULNERABLE_TO]->(c:CVE)
RETURN total_cves,
       total_devices,
       count(DISTINCT d) as vulnerable_devices,
       count(c) as total_vulnerabilities,
       avg(c.cvss_score) as avg_cvss_score;

// CVSS severity distribution
MATCH (c:CVE)
RETURN c.cvss_severity, count(c) as count
ORDER BY 
  CASE c.cvss_severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH' THEN 2
    WHEN 'MEDIUM' THEN 3
    WHEN 'LOW' THEN 4
    ELSE 5
  END;

// Vendor vulnerability distribution
MATCH (c:CVE)
WHERE c.vendor IS NOT NULL AND c.vendor <> 'UNKNOWN'
RETURN c.vendor, count(c) as cve_count, avg(c.cvss_score) as avg_cvss
ORDER BY cve_count DESC
LIMIT 20;

// ==================== CLEANUP ====================

// Delete all nodes and relationships (use with caution!)
// MATCH (n)
// DETACH DELETE n;

// Delete only test data
// MATCH (d:Device)
// WHERE d.hostname STARTS WITH 'test-'
// DETACH DELETE d;

