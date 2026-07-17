import os
import random
import json
import sqlite3
from datetime import datetime, timedelta
import math
from werkzeug.security import generate_password_hash

# Import connection helper
try:
    from database.connection import get_db_connection, init_db
except ModuleNotFoundError:
    from connection import get_db_connection, init_db

# Seed Names & Configuration
LOCATIONS = [
    "New York, USA", "London, UK", "Mumbai, India", "Sydney, Australia", 
    "San Francisco, USA", "Toronto, Canada", "Tokyo, Japan", "Frankfurt, Germany", 
    "Singapore", "Paris, France", "Dubai, UAE", "Chicago, USA"
]

DEVICES = [
    "iPhone 15 Pro", "Samsung Galaxy S23", "MacBook Pro M3", 
    "Dell XPS 15", "Lenovo ThinkPad X1 Carbon", "iPad Air", 
    "Google Pixel 8", "HP Spectre x360"
]

BROWSERS = ["Chrome", "Safari", "Firefox", "Edge"]

OPERATING_SYSTEMS = {
    "iPhone 15 Pro": "iOS 17",
    "Samsung Galaxy S23": "Android 14",
    "MacBook Pro M3": "macOS Sonoma",
    "Dell XPS 15": "Windows 11",
    "Lenovo ThinkPad X1 Carbon": "Windows 11",
    "iPad Air": "iPadOS 17",
    "Google Pixel 8": "Android 14",
    "HP Spectre x360": "Windows 11"
}

RECEIVERS = [
    "Amazon Web Services", "Netflix Inc.", "Spotify Premium", "T-Mobile USA",
    "Target Corp.", "Starbucks Coffee", "Chevron Gas", "ConEd Power Utility",
    "Chase Auto Finance", "ACME Rental Mgmt", "Comcast Cable", "Safeway Inc.",
    "Uber Technologies", "Delta Air Lines", "Best Buy Co.", "Walmart Stores"
]

FIRST_NAMES = [
    "John", "Jane", "Michael", "Emily", "David", "Sarah", "James", "Jessica", "Robert", "Karen",
    "William", "Lisa", "Richard", "Nancy", "Joseph", "Betty", "Thomas", "Sandra", "Charles", "Ashley",
    "Daniel", "Dorothy", "Matthew", "Donna", "Anthony", "Carol", "Mark", "Michelle", "Donald", "Amanda",
    "Steven", "Helen", "Paul", "Elizabeth", "Andrew", "Stephanie", "Joshua", "Rebecca", "Kenneth", "Deborah",
    "Kevin", "Sharon", "Brian", "Laura", "George", "Cynthia", "Edward", "Kathleen", "Ronald", "Amy",
    "Timothy", "Shirley", "Jason", "Angela", "Jeffrey", "Helen", "Ryan", "Anna", "Jacob", "Brenda",
    "Gary", "Pamela", "Nicholas", "Nicole", "Eric", "Samantha", "Stephen", "Katherine", "Jonathan", "Christine",
    "Larry", "Debra", "Justin", "Rachel", "Scott", "Carolyn", "Brandon", "Janet", "Benjamin", "Catherine",
    "Samuel", "Maria", "Gregory", "Heather", "Alexander", "Diane", "Frank", "Virginia", "Patrick", "Julie",
    "Raymond", "Joyce", "Jack", "Victoria", "Dennis", "Olivia", "Jerry", "Kelly", "Tyler", "Christina"
]

LAST_NAMES = [
    "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez",
    "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
    "Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark", "Ramirez", "Lewis", "Robinson",
    "Walker", "Young", "Allen", "King", "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores",
    "Green", "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell", "Carter", "Roberts",
    "Gomez", "Phillips", "Evans", "Turner", "Diaz", "Parker", "Cruz", "Edwards", "Collins", "Reyes",
    "Stewart", "Morris", "Morales", "Murphy", "Cook", "Rogers", "Gutierrez", "Ortiz", "Morgan", "Cooper",
    "Peterson", "Bailey", "Reed", "Kelly", "Howard", "Ramos", "Kim", "Cox", "Ward", "Richardson",
    "Watson", "Brooks", "Chavez", "Wood", "James", "Bennett", "Gray", "Mendoza", "Ruiz", "Hughes"
]

def generate_ip(location):
    """Generate a consistent IP address prefix based on location."""
    seed_num = sum(ord(c) for c in location) % 250
    return f"{100 + seed_num // 2}.{20 + seed_num % 100}.{random.randint(1, 254)}.{random.randint(1, 254)}"

def generate_geolocation(location):
    """Generate mock geocoordinates based on location."""
    coords = {
        "New York, USA": "40.7128, -74.0060",
        "London, UK": "51.5074, -0.1278",
        "Mumbai, India": "19.0760, 72.8777",
        "Sydney, Australia": "-33.8688, 151.2093",
        "San Francisco, USA": "37.7749, -122.4194",
        "Toronto, Canada": "43.6532, -79.3832",
        "Tokyo, Japan": "35.6762, 139.6503",
        "Frankfurt, Germany": "50.1109, 8.6821",
        "Singapore": "1.3521, 103.8198",
        "Paris, France": "48.8566, 2.3522",
        "Dubai, UAE": "25.2048, 55.2708",
        "Chicago, USA": "41.8781, -87.6298"
    }
    return coords.get(location, "0.0000, 0.0000")

def seed_data():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Clear/Drop existing tables to rebuild new schemas
    tables = ['threat_timelines', 'threat_alerts', 'quantum_alerts', 'transactions', 'login_logs', 'customer_profiles', 'users', 'logins', 'customers']
    for table in tables:
        try:
            cursor.execute(f"DROP TABLE IF EXISTS {table}")
        except Exception as e:
            print(f"Error clearing {table}: {e}")
            pass
    conn.commit()
    conn.close()

    # Re-initialize the database schema
    init_db()

    conn = get_db_connection()
    cursor = conn.cursor()

    print("Seeding Admin account...")
    admin_pw_hash = generate_password_hash("admin123")
    cursor.execute("""
        INSERT INTO users (name, email, mobile_number, password_hash, role) 
        VALUES (?, ?, ?, ?, ?)
    """, ("Admin SecOps", "admin@nexusshield.com", "555-0199", admin_pw_hash, "admin"))

    print("Generating 105 customer users and normal profiles...")
    customers_data = []
    
    # Hash password once to speed up seed execution
    std_pw_hash = generate_password_hash("password123")
    
    for i in range(105):
        first = FIRST_NAMES[i % len(FIRST_NAMES)]
        last = LAST_NAMES[i % len(LAST_NAMES)]
        if i >= len(FIRST_NAMES):
            first = f"{first} Jr."
        name = f"{first} {last}"
        email = f"{first.lower().replace('.', '')}.{last.lower()}@nexusshield-bank.com"
        mobile = f"+1-555-{random.randint(100, 999):03d}-{random.randint(1000, 9999):04d}"
        
        cursor.execute("""
            INSERT INTO users (name, email, mobile_number, password_hash, role) 
            VALUES (?, ?, ?, ?, 'customer')
        """, (name, email, mobile, std_pw_hash))
        customer_id = cursor.lastrowid
        
        # Profile preferences
        loc = random.choice(LOCATIONS)
        device = random.choice(DEVICES)
        browser = random.choice(BROWSERS)
        
        r = random.random()
        if r < 0.6:
            avg_txn = round(random.uniform(20.0, 150.0), 2)
            pattern = "Conservative"
            freq = random.randint(15, 30)
        elif r < 0.9:
            avg_txn = round(random.uniform(150.0, 800.0), 2)
            pattern = "Moderate"
            freq = random.randint(8, 20)
        else:
            avg_txn = round(random.uniform(800.0, 5000.0), 2)
            pattern = "High-Volume"
            freq = random.randint(4, 12)
            
        start_hour = random.randint(7, 10)
        end_hour = random.randint(18, 23)
        time_start = f"{start_hour:02d}:00"
        time_end = f"{end_hour:02d}:00"
        
        fav_receivers = random.sample(RECEIVERS, random.randint(2, 4))
        monthly_pattern = {
            "weekend_active": random.choice([True, False]),
            "highest_spending_day": random.choice(["Friday", "Saturday", "Monday"]),
            "max_single_limit": round(avg_txn * 5, 2)
        }
        
        cursor.execute("""
            INSERT INTO customer_profiles (
                customer_id, normal_login_location, preferred_device, preferred_browser,
                login_time_start, login_time_end, avg_transaction_amount, spending_pattern,
                transaction_frequency, frequently_used_receivers, monthly_behavior_pattern
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            customer_id, loc, device, browser, time_start, time_end, avg_txn, pattern,
            freq, json.dumps(fav_receivers), json.dumps(monthly_pattern)
        ))
        
        customers_data.append({
            'id': customer_id,
            'name': name,
            'location': loc,
            'device': device,
            'browser': browser,
            'avg_txn': avg_txn,
            'pattern': pattern,
            'time_start': start_hour,
            'time_end': end_hour,
            'receivers': fav_receivers,
            'limit': monthly_pattern["max_single_limit"]
        })
        
    conn.commit()
    print("Users & customer_profiles created.")

    print("Generating historical login telemetry & transaction behaviors...")
    base_time = datetime.now() - timedelta(days=30)
    tx_counter = 10000
    
    for cust in customers_data:
        cid = cust['id']
        num_logins = random.randint(8, 15)
        
        for l_idx in range(num_logins):
            offset = random.uniform(0, 30)
            login_dt = base_time + timedelta(days=offset)
            
            hour = random.randint(cust['time_start'], cust['time_end'])
            minute = random.randint(0, 59)
            login_dt = login_dt.replace(hour=hour, minute=minute)
            
            loc = cust['location']
            ip = generate_ip(loc)
            dev = cust['device']
            browser = cust['browser']
            os_name = OPERATING_SYSTEMS[dev]
            
            failed = 0
            if random.random() < 0.05:
                failed = 1
                
            net_type = random.choice(["Wi-Fi", "Cellular", "Corporate"])
            dur = random.randint(3, 25)
            status = "Success"
            geo = generate_geolocation(loc)
            
            cursor.execute("""
                INSERT INTO login_logs (
                    customer_id, login_time, login_location, ip_address, browser,
                    operating_system, device, failed_login_attempts, network_type,
                    session_duration, login_status, geolocation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cid, login_dt.strftime("%Y-%m-%d %H:%M:%S"), loc, ip, browser,
                os_name, dev, failed, net_type, dur, status, geo
            ))
            
            login_id = cursor.lastrowid
            
            # Generate transaction for about 80% of logins
            if random.random() < 0.8:
                tx_dt = login_dt + timedelta(minutes=random.randint(1, 10))
                amt = round(random.uniform(5.0, cust['avg_txn'] * 1.5), 2)
                tx_type = random.choice(["Transfer", "Payment", "Withdrawal"])
                sender = cust['name']
                receiver = random.choice(cust['receivers'])
                pay_method = random.choice(["Debit Card", "Credit Card", "Mobile Wallet"])
                tx_id = f"TXN{tx_counter}"
                tx_counter += 1
                
                cursor.execute("""
                    INSERT INTO transactions (
                        customer_id, login_id, transaction_id, amount, transaction_type,
                        sender, receiver, location, transaction_time, payment_method, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    cid, login_id, tx_id, amt, tx_type, sender, receiver, loc,
                    tx_dt.strftime("%Y-%m-%d %H:%M:%S"), pay_method, "Approved"
                ))

    conn.commit()
    print("Normal login_logs and transactions seeded.")

    # ------------------ INJECT SPECIFIC THREAT ALERTS ------------------
    print("Injecting cybersecurity threats & fraud patterns...")
    
    def create_threat(cid, login_data, txn_data, pattern, risk, conf, sim, drift, reasons, action, dt):
        cursor.execute("""
            INSERT INTO login_logs (
                customer_id, login_time, login_location, ip_address, browser,
                operating_system, device, failed_login_attempts, network_type,
                session_duration, login_status, geolocation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            cid, dt.strftime("%Y-%m-%d %H:%M:%S"), login_data['loc'], login_data['ip'], login_data['browser'],
            login_data['os'], login_data['device'], login_data['failed'], login_data['network'],
            login_data['dur'], login_data['status'], login_data['geo']
        ))
        login_id = cursor.lastrowid
        
        txn_id_db = None
        if txn_data:
            tx_id_str = f"TXN{random.randint(80000, 99999)}"
            cursor.execute("""
                INSERT INTO transactions (
                    customer_id, login_id, transaction_id, amount, transaction_type,
                    sender, receiver, location, transaction_time, payment_method, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cid, login_id, tx_id_str, txn_data['amt'], txn_data['type'], txn_data['sender'],
                txn_data['receiver'], txn_data['loc'], (dt + timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S"),
                txn_data['pay_method'], txn_data['status']
            ))
            txn_id_db = cursor.lastrowid
            
        cursor.execute("""
            INSERT INTO threat_alerts (
                customer_id, login_id, transaction_id, risk_score, confidence_score,
                similarity_score, drift_score, threat_pattern, explainable_ai, action_taken, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', ?)
        """, (
            cid, login_id, txn_id_db, risk, conf, sim, drift, pattern, json.dumps(reasons), action, dt.strftime("%Y-%m-%d %H:%M:%S")
        ))
        alert_id = cursor.lastrowid
        
        timeline_events = [
            f"Customer login attempted at {dt.strftime('%H:%M %p')}.",
            f"Correlation Engine flagged metadata: Browser: {login_data['browser']}, Device: {login_data['device']}, IP: {login_data['ip']}.",
        ]
        
        for reason in reasons:
            timeline_events.append(f"AI Engine anomaly: {reason}.")
            
        if txn_data:
            timeline_events.append(f"Transaction requested: {txn_data['type']} of ${txn_data['amt']} to {txn_data['receiver']}.")
            
        timeline_events.append(f"Threat Pattern classified as: {pattern} (Risk Score: {risk}%).")
        timeline_events.append(f"Decision Engine triggered automated block: Recommendation → {action}.")
        
        for idx, event in enumerate(timeline_events):
            cursor.execute("""
                INSERT INTO threat_timelines (alert_id, event_time, event_description, step_order)
                VALUES (?, ?, ?, ?)
            """, (alert_id, (dt + timedelta(seconds=idx*30)).strftime("%I:%M %p"), event, idx + 1))
            
        return alert_id

    now_dt = datetime.now()
    
    # 1. Impossible Travel Attack (Customer 15)
    c15 = customers_data[15]
    login_data = {
        'loc': 'Paris, France', 'ip': '194.254.43.11', 'browser': 'Safari',
        'os': 'iOS 17', 'device': 'iPhone 15 Pro', 'failed': 0, 'network': 'Cellular',
        'dur': 2, 'status': 'Success', 'geo': '48.8566, 2.3522'
    }
    txn_data = {
        'amt': 1450.0, 'type': 'Transfer', 'sender': c15['name'], 'receiver': 'Xavier Dubois LLC',
        'loc': 'Paris, France', 'pay_method': 'Wire Transfer', 'status': 'Blocked'
    }
    reasons = ["Impossible Travel (London to Paris in 8 mins)", "Foreign Login Location", "Large Transaction Amount", "Unapproved Receiver"]
    create_threat(c15['id'], login_data, txn_data, "Impossible Travel", 92, 98, 45, 88, reasons, "Hold Transaction & Alert Security Team", now_dt - timedelta(hours=3))

    # 2. Brute Force Login (Customer 30)
    c30 = customers_data[30]
    login_data = {
        'loc': c30['location'], 'ip': '45.12.88.94', 'browser': 'Firefox',
        'os': 'Linux Mint', 'device': 'Lenovo ThinkPad X1 Carbon', 'failed': 6, 'network': 'VPN',
        'dur': 1, 'status': 'Success', 'geo': generate_geolocation(c30['location'])
    }
    txn_data = {
        'amt': 20.0, 'type': 'Withdrawal', 'sender': c30['name'], 'receiver': 'Local ATM',
        'loc': c30['location'], 'pay_method': 'Debit Card', 'status': 'Blocked'
    }
    reasons = ["Excessive Failed Login Attempts (6)", "Suspicious OS/Browser Combination", "VPN Network Tunneling"]
    create_threat(c30['id'], login_data, txn_data, "Brute Force Login", 85, 95, 30, 20, reasons, "Request Face Authentication & Temporarily Freeze Account", now_dt - timedelta(hours=8))

    # 3. Credential Stuffing (Customer 45)
    c45 = customers_data[45]
    login_data = {
        'loc': 'Frankfurt, Germany', 'ip': '91.240.118.5', 'browser': 'Chrome',
        'os': 'Windows 11', 'device': 'HP Spectre x360', 'failed': 8, 'network': 'VPN',
        'dur': 0, 'status': 'Blocked', 'geo': '50.1109, 8.6821'
    }
    reasons = ["Failed Logins Across Multiple Accounts from same IP/Device", "Foreign VPN IP Address Detected"]
    create_threat(c45['id'], login_data, None, "Credential Stuffing", 78, 90, 22, 10, reasons, "Block IP Address & Trigger OTP Verification", now_dt - timedelta(hours=14))

    # 4. Large Transaction Fraud / Card Fraud (Customer 60)
    c60 = customers_data[60]
    login_data = {
        'loc': c60['location'], 'ip': generate_ip(c60['location']), 'browser': 'Chrome',
        'os': 'macOS Sonoma', 'device': 'MacBook Pro M3', 'failed': 0, 'network': 'Wi-Fi',
        'dur': 12, 'status': 'Success', 'geo': generate_geolocation(c60['location'])
    }
    txn_data = {
        'amt': c60['avg_txn'] * 12,
        'type': 'Transfer', 'sender': c60['name'], 'receiver': 'Crypto Exchange Global',
        'loc': c60['location'], 'pay_method': 'Credit Card', 'status': 'Held'
    }
    reasons = [f"Transaction Amount (${c60['avg_txn']*12:.2f}) exceeds average limit by 1200%", "Unusual High-Risk Receiver (Crypto Exchange)", "Rapid Transfer Request After Login"]
    create_threat(c60['id'], login_data, txn_data, "Card Fraud", 88, 97, 85, 96, reasons, "Hold Transaction & Send OTP Verification", now_dt - timedelta(hours=22))

    # 5. Money Laundering Pattern (Customer 75)
    c75 = customers_data[75]
    login_data = {
        'loc': c75['location'], 'ip': generate_ip(c75['location']), 'browser': c75['browser'],
        'os': 'macOS Sonoma', 'device': c75['device'], 'failed': 0, 'network': 'Wi-Fi',
        'dur': 45, 'status': 'Success', 'geo': generate_geolocation(c75['location'])
    }
    txn_data = {
        'amt': 9950.0,
        'type': 'Transfer', 'sender': c75['name'], 'receiver': 'Shell Corp Offshore LLC',
        'loc': c75['location'], 'pay_method': 'Wire Transfer', 'status': 'Held'
    }
    reasons = ["Structuring Pattern: Amount just under $10,000 threshold", "Receiver flag: High-risk offshore shell company", "Drastic behavior drift in transfer value"]
    create_threat(c75['id'], login_data, txn_data, "Money Laundering Pattern", 82, 92, 90, 89, reasons, "Hold Transaction & Escalate to Security Analyst", now_dt - timedelta(days=1))

    # 6. Account Takeover / Suspicious Login (Customer 90)
    c90 = customers_data[90]
    login_data = {
        'loc': 'Dubai, UAE', 'ip': '185.107.56.22', 'browser': 'Edge',
        'os': 'Windows 11', 'device': 'Dell XPS 15', 'failed': 0, 'network': 'Cellular',
        'dur': 1, 'status': 'Success', 'geo': '25.2048, 55.2708'
    }
    txn_data = {
        'amt': 5000.0,
        'type': 'Transfer', 'sender': c90['name'], 'receiver': 'M. Al-Thani Trade',
        'loc': 'Dubai, UAE', 'pay_method': 'Wire Transfer', 'status': 'Blocked'
    }
    reasons = ["Device Drift: Preferred device is iPhone, current Dell XPS", "Browser Drift: Preferred Safari, current Edge", "Unknown Geolocation Login", "Instant transfer after login"]
    create_threat(c90['id'], login_data, txn_data, "Account Takeover", 95, 99, 15, 95, reasons, "Freeze Account & Request Multi-Factor Authentication", now_dt - timedelta(days=2))

    conn.commit()
    print("Threat alerts successfully created.")

    # ------------------ SEED QUANTUM ALERTS ------------------
    print("Generating Quantum cryptography risk events...")
    
    q_alerts = [
        {
            "indicator": "Harvest Now, Decrypt Later (HNDL)",
            "details": "Exfiltration of bulk customer transaction tables detected. Data encrypted with AES-256. Flagged due to massive batch request from unapproved external VPN IP 45.22.110.15.",
            "risk_level": "Critical",
            "readiness_status": "Vulnerable",
            "recommendation": "Migrate data storage to Kyber-1024 Post-Quantum Cryptography (PQC). Revoke compromised access tokens and refresh DB credentials.",
            "dt": now_dt - timedelta(hours=1)
        },
        {
            "indicator": "Large Encrypted File Download",
            "details": "Bulk download (8.4 GB) of compressed historical login logs containing encrypted password hashes. Transfer executed during off-hours (02:14 AM).",
            "risk_level": "High",
            "readiness_status": "Under Review",
            "recommendation": "Enforce quantum-resistant key encapsulation (ML-KEM) on SSL/TLS endpoints. Audit administrator login sessions.",
            "dt": now_dt - timedelta(hours=5)
        },
        {
            "indicator": "Certificate Anomaly",
            "details": "Connection requested using SHA-1 root certificate signature (Vulnerable to future Shor's algorithm attacks and collision attacks). Connection initiated by legacy API gateway.",
            "risk_level": "Medium",
            "readiness_status": "Vulnerable",
            "recommendation": "Deprecate RSA-1024 and SHA-1 certificates immediately. Upgrade gateway to dual-signature certificates (RSA + Dilithium).",
            "dt": now_dt - timedelta(hours=12)
        },
        {
            "indicator": "Encryption Key Access Anomaly",
            "details": "Encryption Key HSM (Hardware Security Module) retrieved 400x within 2 minutes. Pattern indicates key extraction behavior matching brute-force or side-channel harvesting.",
            "risk_level": "Critical",
            "readiness_status": "Under Review",
            "recommendation": "Rotate RSA-4096 Master Private Key. Integrate quantum key distribution (QKD) fiber loop for keyserver queries.",
            "dt": now_dt - timedelta(days=1)
        },
        {
            "indicator": "Long-Term Encrypted Data Collection",
            "details": "Repeated scraping of public HTTPS headers and cipher handshakes from banking gateway. IP matches threat-intel feed for structured exfiltration for future decryption.",
            "risk_level": "Low",
            "readiness_status": "Mitigated",
            "recommendation": "Enable hybrid PQC handshake protocols (X25519 + ML-KEM-768) on NGINX reverse proxy.",
            "dt": now_dt - timedelta(days=3)
        }
    ]

    for q in q_alerts:
        cursor.execute("""
            INSERT INTO quantum_alerts (event_time, indicator, details, risk_level, readiness_status, recommendation, status)
            VALUES (?, ?, ?, ?, ?, ?, 'Active')
        """, (q['dt'].strftime("%Y-%m-%d %H:%M:%S"), q['indicator'], q['details'], q['risk_level'], q['readiness_status'], q['recommendation']))
        
        q_alert_id = cursor.lastrowid
        
        timeline = [
            f"Quantum monitoring detects external endpoint scanning TLS cipher suites.",
            f"Alert triggered: {q['indicator']}.",
            f"Risk classified as {q['risk_level']}; current readiness is {q['readiness_status']}.",
            f"Automated mitigation policy sent: {q['recommendation'][:60]}..."
        ]
        
        for idx, step in enumerate(timeline):
            cursor.execute("""
                INSERT INTO threat_timelines (quantum_alert_id, event_time, event_description, step_order)
                VALUES (?, ?, ?, ?)
            """, (q_alert_id, (q['dt'] + timedelta(minutes=idx*5)).strftime("%I:%M %p"), step, idx + 1))

    conn.commit()
    conn.close()
    print("Quantum alerts successfully created.")
    print("Database seeding completed successfully.")

if __name__ == '__main__':
    init_db()
    seed_data()
    
    # Train the Isolation Forest AI model on the seeded database
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from ai.engine import train_anomaly_model
    train_anomaly_model()
