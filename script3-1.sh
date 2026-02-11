#!/usr/bin/env bash
# IPv6/64 Scanner
# Abheek Mondal © 2026
set -euo pipefail


# argument validation
if [[ $# -lt 1 ]]; then
  echo "Expected: $0 <IPv6 /subnet>  (e.g. 2001:db8:abcd:12::/64)" >&2
  exit 1
fi

TARGET_SUBNET="$1"
OUTPUT_JSON="scan_results.json"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT


# discover_hosts
discover_hosts() {
  echo "Discovering hosts in $TARGET_SUBNET" >&2
  V6_HOSTS_FILE="$TMP_DIR/ipv6_hosts.txt"

  # Nmap host enumeration
  nmap -6 -sn -Pn "$TARGET_SUBNET" -oG - \
      | awk '/Up$/{print $2}' | sort -u > "$V6_HOSTS_FILE"

  if [[ ! -s "$V6_HOSTS_FILE" ]]; then
      echo "No IPv6 hosts discovered. Exiting."
      exit 0
  fi

  echo "Discovered IPv6 hosts:"
  cat "$V6_HOSTS_FILE"
  
  # masscan: port discovery
  for port in 80 443 22 161; do
    echo "masscan -> port $port" >&2
    masscan -6 \
        -p "$port" \
        -iL "$V6_HOSTS_FILE" \
        -- open \
        --rate 10000 \
        -oJ "$TMP_DIR/masscan_$port.json"\
      2> "$TMP_DIR/masscan_${port}.err" || true
  done

  echo "Extracting IPv6 addresses from masscan JSON" >&2

  # python to compile all the hosts in a single temp file
  python3 - "$TMP_DIR" <<'PYEOF' > "$TMP_DIR/hosts.txt"
import sys, json, os
tmp = sys.argv[1]
hosts = set()

for port in (80, 443, 22, 161):
    path = os.path.join(tmp, f"masscan_{port}.json")
    if not os.path.exists(path):
        continue
    try:
        with open(path, 'r') as fh:
            content = fh.read().strip()
            if not content:
                continue
            try:
                doc = json.loads(content)
                if isinstance(doc, list):
                    for ent in doc:
                        ip = ent.get('ip')
                        if ip:
                            hosts.add(ip)
                elif isinstance(doc, dict):
                    ip = doc.get('ip')
                    if ip:
                        hosts.add(ip)
            except json.JSONDecodeError:
                fh.seek(0)
                for line in fh:
                    line = line.strip().rstrip(',')
                    if not line or line.startswith('#'):
                        continue
                    try:
                        ent = json.loads(line)
                        ip = ent.get('ip')
                        if ip:
                            hosts.add(ip)
                    except:
                        continue
    except Exception:
        continue

for h in sorted(hosts):
    print(h)
PYEOF

  # error handling for hosts
  if [[ ! -s "$TMP_DIR/hosts.txt" ]]; then
    cp "$V6_HOSTS_FILE" "$TMP_DIR/hosts.txt"
  fi

  [[ -s "$TMP_DIR/hosts.txt" ]]
}



# Run NSE scripts for each port
scan_host() {
  local host="$1"
  local safe="${host//:/_}"
  echo "nmap -> $host" >&2

  # HTTP/HTTPS
  nmap -6 -sS -sV -p 80,443 \
    --script http-title,http-headers \
    -oX "$TMP_DIR/${safe}_http.xml" \
    "$host" \
    2> "$TMP_DIR/${safe}_http.err" || true

  # SSH
  nmap -6 -sS -sV -p 22 \
    --script ssh-hostkey,ssh2-enum-algos \
    -oX "$TMP_DIR/${safe}_ssh.xml" \
    "$host" \
    2> "$TMP_DIR/${safe}_ssh.err" || true

  # SNMP
  nmap -6 -sS -sU -p 161 \
    --script snmp-info \
    -oX "$TMP_DIR/${safe}_snmp.xml" \
    -Pn "$host" \
    2> "$TMP_DIR/${safe}_snmp.err" || true
}


# JSON Output - annoying and lots of trial and error
generate_output() {
  local tmp="$1"
  local out="$2"
  python3 - "$tmp" "$out" <<'PYEOF'
import sys, os, xml.etree.ElementTree as ET, json, glob

tmp = sys.argv[1]
out = sys.argv[2]
results = {"subnet": os.environ.get("TARGET_SUBNET"), "hosts": []}
host_map = {}

def ip_from_xml(root):
    for a in root.findall(".//address"):
        addr = a.attrib.get("addr")
        if addr and ":" in addr:
            return addr
    return None

def merge_nse(data, sid, output):
    if output is None:
        return
    if sid == "ssh2-enum-algos":
        data["algorithms"] = output
    elif sid == "ssh-hostkey":
        data["hostkey"] = output
    elif sid in ("http-title","http-title.nse"):
        data["title"] = output
    elif sid == "http-headers":
        data["headers"] = output
    elif sid in ("http-server-header","http-server"):
        data["server"] = output
    elif sid == "snmp-info":
        data["info"] = output
        lines = [l.strip() for l in output.splitlines() if l.strip()]
        for ln in lines:
            if len(ln) > 60 or any(k in ln.lower() for k in ("cisco","linux","ios","system")):
                data["sysdescr"] = ln
                break
    else:
        data[sid] = output

for xml_file in glob.glob(os.path.join(tmp, "*.xml")):
    try:
        tree = ET.parse(xml_file)
    except Exception:
        continue
    root = tree.getroot()
    ip = ip_from_xml(root)
    if not ip:
        continue
    if ip not in host_map:
        host_map[ip] = []
    for port in root.findall(".//port"):
        try:
            pid = int(port.attrib.get("portid"))
        except:
            continue
        proto = port.attrib.get("protocol")
        existing = next((s for s in host_map[ip] if s.get("port")==pid and s.get("protocol")==proto), None)
        if not existing:
            existing = {"port": pid, "protocol": proto, "service": None, "version": None, "nse_data": {}}
            host_map[ip].append(existing)
        svc = port.find("service")
        if svc is not None:
            name = svc.attrib.get("name")
            version = svc.attrib.get("version")
            if pid == 443:
                existing["service"] = "https"
            elif pid == 80:
                existing["service"] = "http"
            elif pid == 22:
                existing["service"] = "ssh"
            elif pid == 161:
                existing["service"] = "snmp"
            else:
                existing["service"] = name or existing["service"]
            existing["version"] = version or existing["version"]
        for script in port.findall("script"):
            sid = script.attrib.get("id")
            outp = script.attrib.get("output")
            if outp is None:
                pieces = []
                for child in script:
                    txt = ET.tostring(child, encoding='unicode', method='text')
                    if txt and txt.strip():
                        pieces.append(txt.strip())
                outp = "\n".join(pieces) if pieces else None
            if outp:
                merge_nse(existing["nse_data"], sid, outp)

for ip in sorted(host_map.keys()):
    services = []
    for svc in sorted(host_map[ip], key=lambda x: x.get("port", 0)):
        nse = svc.get("nse_data") or None
        services.append({
            "nse_data": nse,
            "port": svc.get("port"),
            "protocol": svc.get("protocol"),
            "service": svc.get("service"),
            "version": svc.get("version")
        })
    results["hosts"].append({"ipv6": ip, "services": services})

with open(out, "w") as fh:
    json.dump(results, fh, indent=2)
print(f"[done] wrote {out}", file=sys.stderr)
PYEOF
}


# Main function
export TARGET_SUBNET

if ! discover_hosts; then
  echo "No hosts discovered. Exiting." >&2

  # diagnostics for troubleshooting
  for p in 80 443 22 161; do
    errf="$TMP_DIR/masscan_${p}.err"
    if [[ -s "$errf" ]]; then
      echo "---- masscan stderr (port $p) ----" >&2
      sed -n '1,120p' "$errf" >&2 || true
    fi
  done

  exit 0
fi

# go through every discovered hosts and run scripts
while IFS= read -r host; do
  [[ -z "$host" ]] && continue
  scan_host "$host"
done < "$TMP_DIR/hosts.txt"

# parse xmls > final json
generate_output "$TMP_DIR" "$OUTPUT_JSON"

echo "$LOG_PREFIX Finished. JSON -> $OUTPUT_JSON"
