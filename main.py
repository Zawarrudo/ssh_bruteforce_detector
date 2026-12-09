from datetime import datetime, timedelta
from collections import defaultdict, deque
import ipaddress

LOG_FILE = "samples/auth_sample.log"

MAX_ATTEMPTS = 5
TIME_WINDOW = 60 # seconds


def parse_line(line):
    if "sshd" not in line:
        return None
    if "Failed password" in line:
        status = "failed"
    elif "Accepted" in line:
        status = "accepted"
    else:
        return None

    partes = line.split()

    try:
        invert = partes[::-1]
        i = invert.index("from")
        pos_from = len(partes) - 1 - i
        ip = partes[pos_from + 1]
        ipaddress.ip_address(ip)

        pos_for = partes.index("for")
    except (ValueError, IndexError):
        return None

    middle = partes[pos_for + 1 : pos_from]

    if middle[:2] == ["invalid", "user"]:
        valid_user = False
        user_words = middle[2:]
    else:
        valid_user = True
        user_words = middle

    if not user_words:
        return None

    user = " ".join(user_words)

    
    timeSplit = partes[:3]
    pre_time = " ".join(timeSplit)
    year = datetime.now().year    
    year_str = str(year)

    time = (year_str + " " + pre_time)

    try:
        time = datetime.strptime(time, "%Y %b %d %H:%M:%S")
    except ValueError:
        return None

    return {
        "timestamp": time,
        "status": status,
        "valid_user": valid_user,
        "user": user,
        "ip": ip,
    }
 

def read_events(path):
    try:
        with open(path) as f:
            for line in f:
                event = parse_line(line)
                if event is not None:
                    yield event
    except FileNotFoundError:
        print(f"File not found: {path}")
    except PermissionError:
        print(f"No permission to read: {path}")


def detect_bruteforce(events):
    alerts = []

    attempts = defaultdict(deque)
    flagged = set()
    
    window = timedelta(seconds=TIME_WINDOW)

    for ev in events:
        ip = ev["ip"]
        ts = ev["timestamp"]

        if ev["status"] == "failed":
            queue = attempts[ip]
            queue.append(ts)

            while queue and queue[0] < ts - window:
                queue.popleft()
            
            if len(queue) >= MAX_ATTEMPTS and ip not in flagged:
                flagged.add(ip)
                alerts.append({
                    "type": "bruteforce",
                    "severity": "medium",
                    "ip": ip,
                    "timestamp": ts,
                    "failures_in_window": len(queue),
                })
        elif ev["status"] == "accepted":
            if ip in flagged:
                alerts.append({
                    "type": "success_after_bruteforce",
                    "severity": "critical",
                    "ip": ip,
                    "user": ev["user"],
                    "timestamp": ts,
                })

    return alerts

def main():
    events = read_events(LOG_FILE)
    for alert in detect_bruteforce(events):
        print(alert)

if __name__ == "__main__":
    main()