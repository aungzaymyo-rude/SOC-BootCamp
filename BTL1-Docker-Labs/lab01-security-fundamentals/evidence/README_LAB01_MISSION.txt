=== BTL1 LAB 01: SECURITY FUNDAMENTALS & AD/LDAP TRIAGE ===
Target 1 (Web/SSH/FTP): 172.28.1.20 (Web also on http://localhost:8081)
Target 2 (OpenLDAP AD): 172.28.1.30 (also on localhost:389)
Base DN : dc=cerulean,dc=local
Bind DN : cn=admin,dc=cerulean,dc=local
Password: BTL1AdminPassword!

Tasks:
1. Run Nmap (-F, -sS, -sV) against 172.28.1.20 and record all open ports + service versions.
2. Inspect robots.txt and FTP banner on 172.28.1.20 to capture both flags.
3. Query LDAP (ldapsearch or Windows Softerra LDAP Browser on localhost:389) to identify the rogue account added to SG-IT-FullAccess-Global.
4. Review sample_nmap_scan.txt & sample_get_aduser_output.txt below even if Docker is offline!
