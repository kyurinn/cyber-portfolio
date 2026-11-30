import sys                                                               
import re                                                                
import json                                                              
from collections import Counter                                          
from pathlib import Path

LOG_FILE = './data/sample_auth.log'
LOG_PATTERN = re.compile(                                                
        r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"                
        r"\S+\s+sshd\[\d+\]:\s+"                                             
        r"Failed password for (?:invalid user\s+)?(?P<user>\S+)\s+"          
        r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"                            
    )

def parse_log(file_path):
    ip_counter = Counter()
    user_counter = Counter()
    incidents = []

    with open(file_path, 'r', encoding="utf-8") as file:
        for line in file:
            match = LOG_PATTERN.search(line)
            if match:
                data = match.groupdict()
                ip_counter[data["ip"]] += 1
                user_counter[data["user"]] += 1
                incidents.append(data)
    
    return {
        "ip_counts": ip_counter,
        "user_counts": user_counter,
        "incidents": incidents
    }

def export_json(data, output_path="attacks.json"):               
        "Exporta a JSON."
        report = {
            "top_ips": dict(data["ip_counts"].most_common(5)),
            "top_users": dict(data["user_counts"].most_common(5)),           
            "total_failed_attempts": len(data["incidents"]),
            "incidents": data["incidents"]
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4)
        print(f"[+] Reported: {output_path}")        
  

if __name__ == "__main__":
    log_path = sys.argv[1] if len(sys.argv) > 1 else LOG_FILE            
        
    path_obj = Path(log_path)
    if not path_obj.exists():
        print(f"[-] Error: File {log_path} doesn't exists.")            
        sys.exit(1)

    result = parse_log(path_obj)

    print(f"Total failed attempts: {len(result['incidents'])}")  
    print("\nTop IPs:")
    for ip, count in result["ip_counts"].most_common(5):
        print(f"  {ip:<18} -> {count} intentos")
  
    print("\nTop users:")
    for user, count in result["user_counts"].most_common(5):          
        print(f"  {user:<18} -> {count} intentos")
    print("------------------------\n")
  
    # Exportar el reporte
    export_json(result)