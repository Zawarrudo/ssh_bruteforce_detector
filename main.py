from datetime import datetime, timedelta
from collections import defaultdict, deque
import ipaddress

LOG_FILE = "samples/auth_sample.log"
teste = "Nov 19 10:23:45 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2"

MAX_ATTEMPTS = 5
TIME_WINDOW = 60  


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


if __name__ == "__main__":
    for event in read_events(LOG_FILE):
        print(event)