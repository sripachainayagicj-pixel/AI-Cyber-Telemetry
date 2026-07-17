import os
import csv
import json
import random
from datetime import datetime, timedelta
from flask import Flask, jsonify, request, render_template, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import pandas as pd
import numpy as np

# Local imports
from database.connection import get_db_connection, init_db
from ai.engine import AIEngine

app = Flask(__name__, template_folder='templates', static_folder='static')
app.secret_key = 'nexusshield_xdr_secure_secret_key'

# Initialize the AI Engine
ai_engine = AIEngine()

# Global notification buffer for live alerts in UI
live_notifications = []

def add_notification(type_str, title, message, risk_level="info"):
    """Helper to keep a log of active UI notifications."""
    global live_notifications
    notif = {
        "id": random.randint(100000, 999999),
        "timestamp": datetime.now().strftime("%I:%M:%S %p"),
        "type": type_str,
        "title": title,
        "message": message,
        "risk_level": risk_level
    }
    live_notifications.insert(0, notif)
    live_notifications = live_notifications[:30]

# Add initial system notifications
add_notification("SYSTEM", "NexusShield XDR Initialized", "AI threat correlation engine is active and monitoring.", "low")
add_notification("QUANTUM", "Quantum Shield Active", "Monitoring for HNDL and certificate anomalies.", "low")

# Parse User-Agent for telemetry
def parse_user_agent(ua_string):
    if not ua_string:
        return "Unknown OS", "Unknown Browser", "Desktop PC"
        
    # OS detection
    os_name = "Unknown OS"
    if "Windows" in ua_string:
        os_name = "Windows 11" if "Windows NT 10.0" in ua_string else "Windows 10"
    elif "Macintosh" in ua_string or "Mac OS X" in ua_string:
        os_name = "macOS Sonoma"
    elif "iPhone" in ua_string:
        os_name = "iOS 17"
    elif "iPad" in ua_string:
        os_name = "iPadOS 17"
    elif "Android" in ua_string:
        os_name = "Android 14"
    elif "Linux" in ua_string:
        os_name = "Linux"
        
    # Browser detection
    browser = "Unknown Browser"
    if "Edg" in ua_string:
        browser = "Edge"
    elif "Chrome" in ua_string and "Safari" in ua_string:
        browser = "Chrome"
    elif "Safari" in ua_string and "Chrome" not in ua_string:
        browser = "Safari"
    elif "Firefox" in ua_string:
        browser = "Firefox"
        
    # Device detection
    device = "Desktop PC"
    if "iPhone" in ua_string:
        device = "iPhone 15 Pro"
    elif "iPad" in ua_string:
        device = "iPad Air"
    elif "Android" in ua_string:
        device = "Samsung Galaxy S23" if "Samsung" in ua_string else "Google Pixel 8"
    elif "Macintosh" in ua_string:
        device = "MacBook Pro M3"
    else:
        device = "Dell XPS 15"
        
    return os_name, browser, device

# Helper to get IP location
def get_ip_location(ip):
    # Loopback or local
    if ip == '127.0.0.1' or ip.startswith('192.168.'):
        return "San Francisco, USA"
    # Simple mock map for test diversity
    try:
        first_octet = int(ip.split('.')[0]) if ip and '.' in ip else 100
    except Exception:
        first_octet = 100
    loc_map = {
        0: "New York, USA",
        1: "London, UK",
        2: "Mumbai, India",
        3: "Sydney, Australia",
        4: "Singapore",
        5: "Frankfurt, Germany",
        6: "Paris, France",
        7: "Dubai, UAE",
        8: "Toronto, Canada",
        9: "Tokyo, Japan"
    }
    return loc_map.get(first_octet % 10, "Chicago, USA")

# Source filter SQL helper
def get_source_filter(table_alias=None):
    """
    Appends is_imported condition based on active request view query.
    Values: 'demo' (default), 'imported', or 'combined'.
    """
    src = request.args.get('source', 'demo')
    alias = f"{table_alias}." if table_alias else ""
    if src == 'imported':
        return f" AND {alias}is_imported = 1"
    elif src == 'demo':
        return f" AND {alias}is_imported = 0"
    return ""

# Log Quantum exfiltrations
def log_quantum_alert(indicator, details, risk_level, recommendation, customer_id=None, is_imported=0):
    conn = get_db_connection()
    cursor = conn.cursor()
    sim_dt = datetime.now()
    try:
        cursor.execute("""
            INSERT INTO quantum_alerts (event_time, indicator, details, risk_level, readiness_status, recommendation, status, customer_id, is_imported)
            VALUES (?, ?, ?, ?, 'Vulnerable', ?, 'Active', ?, ?)
        """, (sim_dt.strftime("%Y-%m-%d %H:%M:%S"), indicator, details, risk_level, recommendation, customer_id, is_imported))
        q_alert_id = cursor.lastrowid
        
        # Seed timeline steps
        steps = [
            "Quantum exfiltration sensor triggered on databases.",
            f"Alert compiled: {indicator}.",
            f"Target recommendations generated for database structures."
        ]
        for idx, step_desc in enumerate(steps):
            cursor.execute("""
                INSERT INTO threat_timelines (quantum_alert_id, event_time, event_description, step_order, is_imported)
                VALUES (?, ?, ?, ?, ?)
            """, (q_alert_id, (sim_dt + timedelta(seconds=idx*15)).strftime("%I:%M %p"), step_desc, idx + 1, is_imported))
        conn.commit()
        add_notification("QUANTUM", f"Quantum Event: {indicator}", details[:80] + "...", risk_level.lower())
    except Exception as e:
        print(f"Failed to log quantum alert: {e}")
    finally:
        conn.close()

# ----------------- BASE ROUTES -----------------
@app.route('/')
def home():
    if 'user_id' in session:
        if session.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('customer_dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
        user_row = cursor.fetchone()
        
        if user_row:
            user = dict(user_row)
            if check_password_hash(user['password_hash'], password):
                session['user_id'] = user['id']
                session['name'] = user['name']
                session['role'] = user['role']
                
                # Telemetry extraction
                ip = request.headers.get('X-Forwarded-For', request.remote_addr)
                if ',' in ip: ip = ip.split(',')[0].strip()
                ua = request.headers.get('User-Agent', '')
                os_name, browser, device = parse_user_agent(ua)
                loc = get_ip_location(ip)
                geo = "37.7749, -122.4194" if loc == "San Francisco, USA" else "40.7128, -74.0060"
                
                cursor.execute("""
                    INSERT INTO login_logs (customer_id, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                    VALUES (?, ?, ?, ?, ?, ?, 0, 'Wi-Fi', 15, 'Success', ?, 0)
                """, (user['id'], loc, ip, browser, os_name, device, geo))
                conn.commit()
                conn.close()
                
                log_quantum_alert(
                    "Encryption Key Access Anomaly",
                    f"User {user['name']} fetched credentials from active directories. Session authenticated.",
                    "Low",
                    "Rotate standard API session tokens periodically."
                )

                if user['role'] == 'admin':
                    return redirect(url_for('admin_dashboard'))
                return redirect(url_for('customer_dashboard'))
            else:
                ip = request.headers.get('X-Forwarded-For', request.remote_addr)
                if ',' in ip: ip = ip.split(',')[0].strip()
                ua = request.headers.get('User-Agent', '')
                os_name, browser, device = parse_user_agent(ua)
                loc = get_ip_location(ip)
                
                cursor.execute("""
                    INSERT INTO login_logs (customer_id, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                    VALUES (?, ?, ?, ?, ?, ?, 1, 'Wi-Fi', 0, 'Failed', '0.0, 0.0', 0)
                """, (user['id'], loc, ip, browser, os_name, device))
                conn.commit()
                conn.close()
                
                return render_template('login.html', portal_name='CUSTOMER', login_action='/login', error="Invalid password. Telemetry flag set.")
        else:
            conn.close()
            return render_template('login.html', portal_name='CUSTOMER', login_action='/login', error="Email address not registered.")
            
    return render_template('login.html', portal_name='CUSTOMER', login_action='/login')

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE email = ? AND role = 'admin'", (email,))
        user_row = cursor.fetchone()
        
        if user_row:
            user = dict(user_row)
            if check_password_hash(user['password_hash'], password):
                session['user_id'] = user['id']
                session['name'] = user['name']
                session['role'] = user['role']
                
                # Logging telemetry
                ip = request.headers.get('X-Forwarded-For', request.remote_addr)
                if ',' in ip: ip = ip.split(',')[0].strip()
                ua = request.headers.get('User-Agent', '')
                os_name, browser, device = parse_user_agent(ua)
                loc = get_ip_location(ip)
                
                cursor.execute("""
                    INSERT INTO login_logs (customer_id, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                    VALUES (?, ?, ?, ?, ?, ?, 0, 'Corporate', 60, 'Success', '0.0, 0.0', 0)
                """, (user['id'], loc, ip, browser, os_name, device))
                conn.commit()
                conn.close()
                
                log_quantum_alert(
                    "Suspicious Administrative Action",
                    f"Administrator authenticated from IP {ip}. Master console access granted.",
                    "Medium",
                    "Enforce hardware security keys (FIDO2) for Seops logins."
                )
                
                return redirect(url_for('admin_dashboard'))
            else:
                conn.close()
                return render_template('login.html', portal_name='ADMIN', login_action='/admin/login', error="Invalid administrator password.")
        else:
            conn.close()
            return render_template('login.html', portal_name='ADMIN', login_action='/admin/login', error="No admin account found with this email.")
            
    return render_template('login.html', portal_name='ADMIN', login_action='/admin/login')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        mobile = request.form.get('mobile', '').strip()
        password = request.form.get('password', '')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Check if email exists
        cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
        if cursor.fetchone():
            conn.close()
            return render_template('register.html', error="Email address already registered.")
            
        hashed_pw = generate_password_hash(password)
        
        # Save User
        cursor.execute("""
            INSERT INTO users (name, email, mobile_number, password_hash, role, is_imported)
            VALUES (?, ?, ?, ?, 'customer', 0)
        """, (name, email, mobile, hashed_pw))
        customer_id = cursor.lastrowid
        
        # Setup initial empty customer profile
        cursor.execute("""
            INSERT INTO customer_profiles (customer_id, normal_login_location, preferred_device, preferred_browser, avg_transaction_amount, is_imported)
            VALUES (?, 'San Francisco, USA', 'Dell XPS 15', 'Chrome', 0.0, 0)
        """, (customer_id,))
        
        conn.commit()
        conn.close()
        
        return render_template('login.html', portal_name='CUSTOMER', login_action='/login', message="Profile created successfully. Authenticate session below.")
        
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ----------------- CUSTOMER DASHBOARD ROUTES -----------------
@app.route('/dashboard')
def customer_dashboard():
    if 'user_id' not in session or session.get('role') != 'customer':
        return redirect(url_for('login'))
        
    uid = session['user_id']
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Query user details
    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))
    user = dict(cursor.fetchone())
    
    # Query transaction history
    cursor.execute("SELECT * FROM transactions WHERE customer_id = ? ORDER BY transaction_time DESC", (uid,))
    txns = [dict(r) for r in cursor.fetchall()]
    
    # Query warnings flash
    error = request.args.get('error', '')
    message = request.args.get('message', '')
    
    conn.close()
    return render_template('customer_dashboard.html', user=user, txns=txns, error=error, message=message)

@app.route('/dashboard/profile', methods=['POST'])
def update_profile():
    if 'user_id' not in session or session.get('role') != 'customer':
        return redirect(url_for('login'))
        
    uid = session['user_id']
    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip()
    mobile = request.form.get('mobile', '').strip()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            UPDATE users SET name = ?, email = ?, mobile_number = ? WHERE id = ?
        """, (name, email, mobile, uid))
        conn.commit()
        message = "Profile settings updated successfully."
        error = ""
        
        log_quantum_alert(
            "Suspicious Administrative Action",
            f"User profile parameters updated for user: {name} (ID: {uid}).",
            "Low",
            "Monitor HSM configurations when secure fields are written.",
            uid
        )
    except Exception as e:
        conn.rollback()
        error = f"Update failed: {str(e)}"
        message = ""
    finally:
        conn.close()
        
    return redirect(url_for('customer_dashboard', error=error, message=message))

@app.route('/dashboard/transaction', methods=['POST'])
def new_transaction():
    if 'user_id' not in session or session.get('role') != 'customer':
        return redirect(url_for('login'))
        
    uid = session['user_id']
    amount = float(request.form.get('amount', 0.0))
    receiver = request.form.get('receiver', '').strip()
    txn_type = request.form.get('type', 'Transfer')
    pay_method = request.form.get('payment_method', 'Wire Transfer')
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Get last login details of this user to link telemetry
    cursor.execute("SELECT * FROM login_logs WHERE customer_id = ? ORDER BY login_time DESC LIMIT 1", (uid,))
    last_log = dict(cursor.fetchone())
    
    # Customer name
    cursor.execute("SELECT name FROM users WHERE id = ?", (uid,))
    cust_name = cursor.fetchone()[0]
    
    loc = last_log['login_location']
    tx_id = f"TXN{random.randint(10000, 99999)}"
    
    # AI behavior evaluation
    login_details = {
        'login_location': last_log['login_location'],
        'device': last_log['device'],
        'browser': last_log['browser'],
        'login_time': last_log['login_time'],
        'failed_login_attempts': last_log['failed_login_attempts'],
        'network_type': last_log['network_type']
    }
    transaction_details = {
        'amount': amount,
        'receiver': receiver,
        'location': loc,
        'type': txn_type
    }
    
    ai_result = ai_engine.analyze_behavior(uid, login_details, transaction_details)
    
    status = 'Approved'
    if ai_result['risk_score'] > 70:
        status = 'Blocked'
    elif ai_result['risk_score'] > 30:
        status = 'Held'
        
    # Save transaction
    cursor.execute("""
        INSERT INTO transactions (customer_id, login_id, transaction_id, amount, transaction_type, sender, receiver, location, payment_method, status, is_imported)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    """, (uid, last_log['id'], tx_id, amount, txn_type, cust_name, receiver, loc, pay_method, status))
    txn_db_id = cursor.lastrowid
    
    if status in ['Blocked', 'Held']:
        cursor.execute("""
            INSERT INTO threat_alerts (customer_id, login_id, transaction_id, risk_score, confidence_score, similarity_score, drift_score, threat_pattern, explainable_ai, action_taken, status, is_imported)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', 0)
        """, (uid, last_log['id'], txn_db_id, ai_result['risk_score'], ai_result['confidence_score'], ai_result['similarity_score'], ai_result['drift_score'], ai_result['threat_pattern'], json.dumps(ai_result['explanations']), ai_result['action_taken']))
        alert_id = cursor.lastrowid
        
        steps = [
            f"Customer logged in from {loc} using {last_log['device']}.",
            f"Transaction request logged: {txn_type} of ${amount:.2f} to {receiver}.",
            f"Correlation Engine detected behavioral mismatch (Similarity: {ai_result['similarity_score']}%, Drift: {ai_result['drift_score']}%).",
            f"Threat classified as {ai_result['threat_pattern']} (Risk Score: {ai_result['risk_score']}%).",
            f"Decision Engine recommended policy: {ai_result['action_taken']}."
        ]
        for idx, step_desc in enumerate(steps):
            cursor.execute("""
                INSERT INTO threat_timelines (alert_id, event_time, event_description, step_order, is_imported)
                VALUES (?, ?, ?, ?, 0)
            """, (alert_id, datetime.now().strftime("%I:%M %p"), step_desc, idx + 1))
            
        add_notification(
            ai_result['threat_pattern'].upper().replace(' ', '_'),
            f"High Risk Transaction: {ai_result['threat_pattern']}",
            f"Customer {cust_name} transfer of ${amount:.2f} to {receiver} is {status}.",
            "high" if status == 'Blocked' else "medium"
        )
        
    conn.commit()
    conn.close()
    
    if amount > 10000.0:
        log_quantum_alert(
            "Large Encrypted File Download",
            f"Bulk exfiltration metadata: transaction of ${amount:.2f} to offshore entity receiver.",
            "High",
            "Enforce Kyber-1024 hybrid public key handshakes on banking endpoints."
        )

    if status == 'Approved':
        msg = f"Transaction {tx_id} approved and dispatched successfully."
        err = ""
    elif status == 'Held':
        msg = ""
        err = f"Transaction {tx_id} placed on HOLD due to behavioral drift. Verification required."
    else:
        msg = ""
        err = f"Transaction {tx_id} BLOCKED by Security Shield. Risk: {ai_result['risk_score']}%."
        
    return redirect(url_for('customer_dashboard', error=err, message=msg))

# ----------------- ADMIN SOC ROUTES -----------------
@app.route('/admin/dashboard')
def admin_dashboard():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    return render_template('index.html')

# ----------------- ADMIN APIs -----------------
@app.route('/api/stats', methods=['GET'])
def get_stats():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        # Total Registered Customers
        cursor.execute(f"SELECT COUNT(*) FROM users WHERE role = 'customer' {get_source_filter()}")
        total_customers = cursor.fetchone()[0]
        
        # Active Users (logins in last 48 hours)
        two_days_ago = (datetime.now() - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(f"SELECT COUNT(DISTINCT customer_id) FROM login_logs WHERE login_time >= ? AND login_status = 'Success' {get_source_filter()}", (two_days_ago,))
        active_users = cursor.fetchone()[0]
        if active_users == 0:
            active_users = int(total_customers * 0.4)
            
        # Today's Transactions
        today_str = datetime.now().strftime("%Y-%m-%d") + "%"
        cursor.execute(f"SELECT COUNT(*), SUM(amount) FROM transactions WHERE transaction_time LIKE ? {get_source_filter()}", (today_str,))
        txn_stats = cursor.fetchone()
        today_txns = txn_stats[0] if txn_stats[0] else 0
        today_volume = round(txn_stats[1], 2) if txn_stats[1] else 0.0
        
        # Fraud Alerts / Active Threats
        cursor.execute(f"SELECT COUNT(*) FROM threat_alerts WHERE status = 'Active' {get_source_filter()}")
        active_alerts = cursor.fetchone()[0]
        
        cursor.execute(f"SELECT COUNT(*) FROM threat_alerts WHERE risk_score >= 70 AND status = 'Active' {get_source_filter()}")
        high_risk_alerts = cursor.fetchone()[0]
        
        # Quantum Alerts
        cursor.execute(f"SELECT COUNT(*) FROM quantum_alerts WHERE status = 'Active' {get_source_filter()}")
        quantum_alerts = cursor.fetchone()[0]
        
        # Risk Score Distribution
        cursor.execute(f"SELECT risk_score FROM threat_alerts WHERE status = 'Active' {get_source_filter()}")
        scores = [row[0] for row in cursor.fetchall()]
        
        safe_count = sum(1 for s in scores if s <= 30)
        medium_count = sum(1 for s in scores if 30 < s <= 70)
        high_count = sum(1 for s in scores if s > 70)
        
        if scores:
            avg_risk = sum(scores) / len(scores)
            threat_intel_score = max(0, int(100 - avg_risk))
        else:
            threat_intel_score = 98
            
        return jsonify({
            "total_customers": total_customers,
            "active_users": active_users,
            "today_transactions": today_txns,
            "today_volume": today_volume,
            "fraud_alerts": active_alerts,
            "high_risk_alerts": high_risk_alerts,
            "quantum_alerts": quantum_alerts,
            "threat_intel_score": threat_intel_score,
            "risk_distribution": {
                "safe": safe_count,
                "medium": medium_count,
                "high": high_count
            }
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/telemetry', methods=['GET'])
def get_telemetry():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    search = request.args.get('search', '')
    status = request.args.get('status', '')
    location = request.args.get('location', '')
    
    query = f"""
        SELECT l.*, c.name as customer_name, c.email as customer_email 
        FROM login_logs l
        JOIN users c ON l.customer_id = c.id
        WHERE c.role = 'customer' {get_source_filter('l')}
    """
    params = []
    
    if search:
        query += " AND (c.name LIKE ? OR l.ip_address LIKE ? OR l.device LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
    if status:
        query += " AND l.login_status = ?"
        params.append(status)
    if location:
        query += " AND l.login_location LIKE ?"
        params.append(f"%{location}%")
        
    query += " ORDER BY l.login_time DESC LIMIT 100"
    
    try:
        cursor.execute(query, params)
        rows = [dict(row) for row in cursor.fetchall()]
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/transactions', methods=['GET'])
def get_transactions():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    search = request.args.get('search', '')
    status = request.args.get('status', '')
    
    query = f"""
        SELECT t.*, c.name as customer_name, l.ip_address, l.device, l.login_location
        FROM transactions t
        JOIN users c ON t.customer_id = c.id
        LEFT JOIN login_logs l ON t.login_id = l.id
        WHERE c.role = 'customer' {get_source_filter('t')}
    """
    params = []
    
    if search:
        query += " AND (c.name LIKE ? OR t.transaction_id LIKE ? OR t.receiver LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
    if status:
        query += " AND t.status = ?"
        params.append(status)
        
    query += " ORDER BY t.transaction_time DESC LIMIT 100"
    
    try:
        cursor.execute(query, params)
        rows = [dict(row) for row in cursor.fetchall()]
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    search = request.args.get('search', '')
    category = request.args.get('category', '')
    min_score = request.args.get('min_score', 0, type=int)
    
    query = f"""
        SELECT a.*, c.name as customer_name, c.email as customer_email,
               l.login_location, l.ip_address, l.device, l.browser, l.operating_system, l.network_type, l.login_time,
               t.transaction_id, t.amount as transaction_amount, t.receiver as transaction_receiver, t.transaction_time, t.payment_method
        FROM threat_alerts a
        JOIN users c ON a.customer_id = c.id
        LEFT JOIN login_logs l ON a.login_id = l.id
        LEFT JOIN transactions t ON a.transaction_id = t.id
        WHERE c.role = 'customer' {get_source_filter('a')}
    """
    params = []
    
    if search:
        query += " AND (c.name LIKE ? OR a.threat_pattern LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])
    if category:
        query += " AND a.threat_pattern = ?"
        params.append(category)
    if min_score > 0:
        query += " AND a.risk_score >= ?"
        params.append(min_score)
        
    query += " ORDER BY a.created_at DESC"
    
    try:
        cursor.execute(query, params)
        rows = []
        for row in cursor.fetchall():
            d = dict(row)
            d['explainable_ai'] = json.loads(d['explainable_ai'])
            rows.append(d)
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/alerts/<int:alert_id>/timeline', methods=['GET'])
def get_alert_timeline(alert_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT event_time, event_description, step_order 
            FROM threat_timelines 
            WHERE alert_id = ? 
            ORDER BY step_order ASC
        """, (alert_id,))
        rows = [dict(row) for row in cursor.fetchall()]
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/quantum/alerts', methods=['GET'])
def get_quantum_alerts():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(f"SELECT * FROM quantum_alerts WHERE 1=1 {get_source_filter()} ORDER BY event_time DESC")
        rows = [dict(row) for row in cursor.fetchall()]
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/quantum/<int:alert_id>/timeline', methods=['GET'])
def get_quantum_timeline(alert_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT event_time, event_description, step_order 
            FROM threat_timelines 
            WHERE quantum_alert_id = ? 
            ORDER BY step_order ASC
        """, (alert_id,))
        rows = [dict(row) for row in cursor.fetchall()]
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/notifications', methods=['GET'])
def get_notifications():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify([]), 200
    return jsonify(live_notifications)

@app.route('/api/customers', methods=['GET'])
def get_customers():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(f"""
            SELECT c.id, c.name, c.email, p.normal_login_location, p.preferred_device, p.preferred_browser,
                   p.avg_transaction_amount, p.spending_pattern, p.transaction_frequency
            FROM users c
            LEFT JOIN customer_profiles p ON c.id = p.customer_id
            WHERE c.role = 'customer' {get_source_filter('c')}
            ORDER BY c.name ASC
        """)
        rows = [dict(row) for row in cursor.fetchall()]
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/simulate', methods=['POST'])
def simulate_attack():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    data = request.json or {}
    attack_type = data.get('attack_type', '')
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        # Fetch a random customer profile from demo records only
        cursor.execute("SELECT customer_id FROM customer_profiles WHERE is_imported = 0")
        cids = [r[0] for r in cursor.fetchall()]
        if not cids:
            return jsonify({"error": "No customers found in database. Seed data first."}), 400
        
        target_cid = random.choice(cids)
        cursor.execute("""
            SELECT c.name, p.* 
            FROM users c 
            JOIN customer_profiles p ON c.id = p.customer_id 
            WHERE c.id = ?
        """, (target_cid,))
        cust_profile = dict(cursor.fetchone())
        
        sim_dt = datetime.now()
        alert_id = None
        q_alert_id = None
        
        if attack_type == 'impossible_travel':
            login_data_1 = {
                'loc': 'New York, USA', 'ip': '108.45.12.89', 'browser': cust_profile['preferred_browser'] or 'Chrome',
                'os': 'macOS Sonoma', 'device': cust_profile['preferred_device'] or 'MacBook Pro M3', 'failed': 0, 'network': 'Wi-Fi',
                'dur': 10, 'status': 'Success', 'geo': '40.7128, -74.0060'
            }
            cursor.execute("""
                INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """, (target_cid, (sim_dt - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"), login_data_1['loc'], login_data_1['ip'], login_data_1['browser'], login_data_1['os'], login_data_1['device'], 0, 'Wi-Fi', 10, 'Success', login_data_1['geo']))
            
            login_data_2 = {
                'loc': 'Tokyo, Japan', 'ip': '122.211.45.101', 'browser': 'Safari',
                'os': 'iOS 17', 'device': 'iPhone 15 Pro', 'failed': 0, 'network': 'Cellular',
                'dur': 1, 'status': 'Success', 'geo': '35.6762, 139.6503'
            }
            cursor.execute("""
                INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """, (target_cid, sim_dt.strftime("%Y-%m-%d %H:%M:%S"), login_data_2['loc'], login_data_2['ip'], login_data_2['browser'], login_data_2['os'], login_data_2['device'], 0, 'Cellular', 1, 'Success', login_data_2['geo']))
            login_id = cursor.lastrowid
            
            txn_amt = round((cust_profile['avg_transaction_amount'] or 100.0) * 4.5, 2)
            cursor.execute("""
                INSERT INTO transactions (customer_id, login_id, transaction_id, amount, transaction_type, sender, receiver, location, transaction_time, payment_method, status, is_imported)
                VALUES (?, ?, ?, ?, 'Transfer', ?, 'Tokyo Node Crypto', ?, ?, 'Mobile Wallet', 'Blocked', 0)
            """, (target_cid, login_id, f"TXN{random.randint(10000, 99999)}", txn_amt, cust_profile['name'], 'Tokyo, Japan', sim_dt.strftime("%Y-%m-%d %H:%M:%S")))
            txn_id = cursor.lastrowid
            
            reasons = ["Impossible Travel: Login from NY & Tokyo in 5 mins", "Device drift: iPhone 15 Pro is not preferred device", "New location: Tokyo, Japan", "Elevated transaction amount"]
            cursor.execute("""
                INSERT INTO threat_alerts (customer_id, login_id, transaction_id, risk_score, confidence_score, similarity_score, drift_score, threat_pattern, explainable_ai, action_taken, status, is_imported)
                VALUES (?, ?, ?, 96, 95, 28, 85, 'Impossible Travel', ?, 'Block Transaction & Escalate Investigation', 'Active', 0)
            """, (target_cid, login_id, txn_id, json.dumps(reasons)))
            alert_id = cursor.lastrowid
            
            steps = [
                f"Customer logged in from New York using {cust_profile['preferred_device'] or 'Desktop'}.",
                f"New login registered from Tokyo, Japan (10,800 km away) just 5 minutes later.",
                "AI engine calculated behavioral similarity at 28% (Critical Drift).",
                f"Correlation Engine detected immediate transaction request of ${txn_amt} to Tokyo Node Crypto.",
                "Threat classified as Impossible Travel; transaction blocked by Intelligent Decision Engine."
            ]
            add_notification("IMPOSSIBLE_TRAVEL", "Impossible Travel Detected!", f"Customer {cust_profile['name']} flagged travelling from NY to Tokyo. Transaction Blocked.", "high")
            
        elif attack_type == 'brute_force':
            login_data = {
                'loc': cust_profile['normal_login_location'] or 'San Francisco, USA', 'ip': '198.51.100.42', 'browser': 'Edge',
                'os': 'Windows 11', 'device': 'Unknown Dell Desktop', 'failed': 5, 'network': 'VPN',
                'dur': 1, 'status': 'Success', 'geo': '0.0, 0.0'
            }
            cursor.execute("""
                INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """, (target_cid, sim_dt.strftime("%Y-%m-%d %H:%M:%S"), login_data['loc'], login_data['ip'], login_data['browser'], login_data['os'], login_data['device'], 5, 'VPN', 1, 'Success', login_data['geo']))
            login_id = cursor.lastrowid
            
            cursor.execute("""
                INSERT INTO transactions (customer_id, login_id, transaction_id, amount, transaction_type, sender, receiver, location, transaction_time, payment_method, status, is_imported)
                VALUES (?, ?, ?, 10.00, 'Withdrawal', ?, 'ATM Cashout', ?, ?, 'Debit Card', 'Blocked', 0)
            """, (target_cid, login_id, f"TXN{random.randint(10000, 99999)}", cust_profile['name'], login_data['loc'], sim_dt.strftime("%Y-%m-%d %H:%M:%S")))
            txn_id = cursor.lastrowid
            
            reasons = ["5 consecutive failed login attempts before success", "Unrecognized device & browser", "Connection routing through suspicious VPN"]
            cursor.execute("""
                INSERT INTO threat_alerts (customer_id, login_id, transaction_id, risk_score, confidence_score, similarity_score, drift_score, threat_pattern, explainable_ai, action_taken, status, is_imported)
                VALUES (?, ?, ?, 88, 92, 40, 30, 'Brute Force Login', ?, 'Freeze Account & Request Face Authentication', 'Active', 0)
            """, (target_cid, login_id, txn_id, json.dumps(reasons)))
            alert_id = cursor.lastrowid
            
            steps = [
                "Multiple authentication failures detected on account within 60 seconds.",
                "Successful login achieved on 6th attempt from unrecognized IP 198.51.100.42.",
                "Correlation Engine flagged VPN network type combined with credentials lock status.",
                "AI engine calculated Brute Force Login profile mismatch.",
                "Intelligent Decision Engine triggered Account Freeze and notified Security Team."
            ]
            add_notification("BRUTE_FORCE", "Brute Force Attack Prevented", f"Account {cust_profile['name']} locked after 5 failures and successful breach.", "high")

        elif attack_type == 'credential_stuffing':
            stuffer_ip = "185.220.101.4"
            reasons = ["High frequency failed logins from shared IP 185.220.101.4", "Different accounts targeted sequentially on same device type"]
            
            targets = random.sample(cids, min(len(cids), 4))
            for t_cid in targets:
                cursor.execute("""
                    INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                    VALUES (?, ?, 'Frankfurt, Germany', ?, 'Chrome', 'Windows 10', 'Generic PC', 3, 'VPN', 0, 'Failed', '50.1109, 8.6821', 0)
                """, (t_cid, sim_dt.strftime("%Y-%m-%d %H:%M:%S"), stuffer_ip))
            
            cursor.execute("""
                INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                VALUES (?, ?, 'Frankfurt, Germany', ?, 'Chrome', 'Windows 10', 'Generic PC', 4, 'VPN', 0, 'Blocked', '50.1109, 8.6821', 0)
            """, (target_cid, sim_dt.strftime("%Y-%m-%d %H:%M:%S"), stuffer_ip))
            login_id = cursor.lastrowid
            
            cursor.execute("""
                INSERT INTO threat_alerts (customer_id, login_id, transaction_id, risk_score, confidence_score, similarity_score, drift_score, threat_pattern, explainable_ai, action_taken, status, is_imported)
                VALUES (?, ?, NULL, 78, 85, 20, 15, 'Credential Stuffing', ?, 'Block IP Address & Trigger OTP Verification', 'Active', 0)
            """, (target_cid, login_id, json.dumps(reasons)))
            alert_id = cursor.lastrowid
            
            steps = [
                f"Rate-limiter detected abnormal auth failure spikes from IP {stuffer_ip}.",
                "Anomalous requests targeted multiple distinct user account IDs.",
                "Session fingerprint matches bot activity signature (identical User-Agent, rotating accounts).",
                "IP matching global Threat Intelligence list of proxy exit nodes.",
                "Automated Firewall rule triggered: IP blocked. Mandatory security check forced on all affected users."
            ]
            add_notification("CREDENTIAL_STUFFING", "Credential Stuffing Detected", f"Multi-account brute-force block on IP {stuffer_ip}.", "medium")
            
        elif attack_type == 'large_transaction':
            txn_amt = round((cust_profile['avg_transaction_amount'] or 100.0) * 15, 2)
            
            login_data = {
                'loc': cust_profile['normal_login_location'] or 'San Francisco, USA', 'ip': get_ip_location('127.0.0.1'), 
                'browser': 'Firefox', 'os': 'macOS Sonoma', 'device': 'MacBook Pro M3', 'failed': 0, 'network': 'Wi-Fi',
                'dur': 4, 'status': 'Success', 'geo': '0.0, 0.0'
            }
            cursor.execute("""
                INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """, (target_cid, sim_dt.strftime("%Y-%m-%d %H:%M:%S"), login_data['loc'], login_data['ip'], login_data['browser'], login_data['os'], login_data['device'], 0, 'Wi-Fi', 4, 'Success', login_data['geo']))
            login_id = cursor.lastrowid
            
            cursor.execute("""
                INSERT INTO transactions (customer_id, login_id, transaction_id, amount, transaction_type, sender, receiver, location, transaction_time, payment_method, status, is_imported)
                VALUES (?, ?, ?, ?, 'Transfer', ?, 'Offshore Crypto Vault Ltd', ?, ?, 'Wire Transfer', 'Held', 0)
            """, (target_cid, login_id, f"TXN{random.randint(10000, 99999)}", txn_amt, cust_profile['name'], 'Cayman Islands', sim_dt.strftime("%Y-%m-%d %H:%M:%S")))
            txn_id = cursor.lastrowid
            
            reasons = [f"Transaction Amount (${txn_amt}) is 1500% of historical average (${cust_profile['avg_transaction_amount']})", "Unusual Receiver: Offshore Crypto Vault Ltd", "Transaction destination differs from normal locale"]
            cursor.execute("""
                INSERT INTO threat_alerts (customer_id, login_id, transaction_id, risk_score, confidence_score, similarity_score, drift_score, threat_pattern, explainable_ai, action_taken, status, is_imported)
                VALUES (?, ?, ?, 91, 97, 85, 98, 'Card Fraud', ?, 'Hold Transaction & Send OTP Verification', 'Active', 0)
            """, (target_cid, login_id, txn_id, json.dumps(reasons)))
            alert_id = cursor.lastrowid
            
            steps = [
                f"Customer logged in normally. Baseline confidence 97%.",
                f"Instant money transfer of ${txn_amt} initiated.",
                "AI engine flagged extreme transaction drift (Drift: 98%).",
                "Receiver flagged by Threat Intelligence as a newly established cryptocurrency intermediary.",
                "Intelligent Decision Engine issued transaction Hold. OTP verification sent to client."
            ]
            add_notification("CARD_FRAUD", "High-Value Fraud Alert", f"Suspicious transaction of ${txn_amt} by {cust_profile['name']}. Placed on Hold.", "high")
            
        elif attack_type == 'quantum_hndl':
            cursor.execute("""
                INSERT INTO quantum_alerts (event_time, indicator, details, risk_level, readiness_status, recommendation, status, customer_id, is_imported)
                VALUES (?, 'Harvest Now, Decrypt Later (HNDL)', 'Bulk query and dump of database ledger discovered. 52,000 sensitive client data records downloaded within 4 seconds. Exfiltration path traced to a known state-sponsored server in Eastern Europe.', 'Critical', 'Vulnerable', 'Upgrade database fields to Kyber-1024 / ML-KEM-1024 encryption. Revoke master API credentials.', 'Active', ?, 0)
            """, (sim_dt.strftime("%Y-%m-%d %H:%M:%S"), target_cid))
            q_alert_id = cursor.lastrowid
            
            steps = [
                "Intrusion detection flagged abnormal read traffic on database tables.",
                "Exfiltration signature verified: encrypted data packets zipped and downloaded in rapid bursts.",
                "HNDL Attack pattern identified: attacker is storing encrypted database files for future quantum computing decryption.",
                "Mitigation active: rotating security tokens and recommending immediate migration to Post-Quantum Cryptography (PQC) standards."
            ]
            add_notification("QUANTUM", "CRITICAL Quantum Alert", "Harvest Now Decrypt Later (HNDL) attack flagged on central records repository.", "high")

        else:
            return jsonify({"error": f"Invalid attack type: {attack_type}"}), 400
            
        if alert_id:
            for idx, step_desc in enumerate(steps):
                cursor.execute("""
                    INSERT INTO threat_timelines (alert_id, event_time, event_description, step_order, is_imported)
                    VALUES (?, ?, ?, ?, 0)
                """, (alert_id, (sim_dt + timedelta(seconds=idx*15)).strftime("%I:%M %p"), step_desc, idx + 1))
        elif q_alert_id:
            for idx, step_desc in enumerate(steps):
                cursor.execute("""
                    INSERT INTO threat_timelines (quantum_alert_id, event_time, event_description, step_order, is_imported)
                    VALUES (?, ?, ?, ?, 0)
                """, (q_alert_id, (sim_dt + timedelta(seconds=idx*15)).strftime("%I:%M %p"), step_desc, idx + 1))
                
        conn.commit()
        
        ret_val = {
            "success": True,
            "attack_type": attack_type,
            "customer_name": cust_profile['name'],
            "customer_id": target_cid,
            "timestamp": sim_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "risk_score": 96 if attack_type == 'impossible_travel' else (88 if attack_type == 'brute_force' else (78 if attack_type == 'credential_stuffing' else (91 if attack_type == 'large_transaction' else 99))),
            "threat_pattern": attack_type.replace('_', ' ').title()
        }
        
        if alert_id:
            ret_val["alert_id"] = alert_id
        if q_alert_id:
            ret_val["quantum_alert_id"] = q_alert_id
            
        return jsonify(ret_val)
        
    except Exception as e:
        conn.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

# ----------------- ANALYTICS DATA ENDPOINT -----------------
@app.route('/api/analytics', methods=['GET'])
def get_analytics():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        # 1. Daily Transactions volume (last 7 days)
        daily_txns = []
        days_label = []
        for i in range(6, -1, -1):
            dt = datetime.now() - timedelta(days=i)
            day_str = dt.strftime("%Y-%m-%d")
            days_label.append(dt.strftime("%b %d"))
            
            cursor.execute(f"SELECT COUNT(*), SUM(amount) FROM transactions WHERE transaction_time LIKE ? {get_source_filter()}", (f"{day_str}%",))
            count, amount = cursor.fetchone()
            daily_txns.append({
                "count": count if count else 0,
                "amount": round(amount, 2) if amount else 0.0
            })
            
        # 2. Alerts by category
        cursor.execute(f"SELECT threat_pattern, COUNT(*) FROM threat_alerts WHERE 1=1 {get_source_filter()} GROUP BY threat_pattern")
        threat_cats = {row[0]: row[1] for row in cursor.fetchall()}
        
        # 3. Device Usage distribution
        cursor.execute(f"SELECT device, COUNT(*) FROM login_logs WHERE 1=1 {get_source_filter()} GROUP BY device ORDER BY COUNT(*) DESC LIMIT 5")
        device_usage = {row[0]: row[1] for row in cursor.fetchall()}
        
        # 4. Browser distribution
        cursor.execute(f"SELECT browser, COUNT(*) FROM login_logs WHERE 1=1 {get_source_filter()} GROUP BY browser ORDER BY COUNT(*) DESC LIMIT 4")
        browser_usage = {row[0]: row[1] for row in cursor.fetchall()}
        
        # 5. Geolocation Login counts
        cursor.execute(f"SELECT login_location, COUNT(*) FROM login_logs WHERE 1=1 {get_source_filter()} GROUP BY login_location ORDER BY COUNT(*) DESC LIMIT 6")
        login_locations = {row[0]: row[1] for row in cursor.fetchall()}
        
        # 6. Quantum Alerts
        cursor.execute(f"SELECT risk_level, COUNT(*) FROM quantum_alerts WHERE 1=1 {get_source_filter()} GROUP BY risk_level")
        quantum_risk_dist = {row[0]: row[1] for row in cursor.fetchall()}
        
        # 7. Monthly Security Stats (Simulation)
        monthly_stats = {
            "labels": ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul"],
            "mitigated_threats": [12, 19, 15, 25, 32, 28, len(threat_cats) + 5],
            "quantum_anomalies": [2, 4, 3, 5, 8, 4, 6]
        }
        
        return jsonify({
            "daily_labels": days_label,
            "daily_transactions": daily_txns,
            "threat_categories": threat_cats,
            "device_usage": device_usage,
            "browser_usage": browser_usage,
            "login_locations": login_locations,
            "quantum_risk_distribution": quantum_risk_dist,
            "monthly_stats": monthly_stats
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

# ----------------- ADMIN CONTROLS ENDPOINT -----------------
@app.route('/api/admin/reset', methods=['POST'])
def admin_reset():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    try:
        from database.seed import seed_data
        from ai.engine import train_anomaly_model
        
        seed_data()
        train_anomaly_model()
        
        global ai_engine
        ai_engine = AIEngine()
        
        log_quantum_alert(
            "Suspicious Administrative Action",
            "Full database rebuild and seeding executed from the admin terminal.",
            "Critical",
            "Implement multi-signature validation for database wipes."
        )
        
        global live_notifications
        live_notifications = []
        add_notification("SYSTEM", "Database Seeded & Trained", "Database was successfully reset. Anomaly model loaded.", "info")
        add_notification("QUANTUM", "Quantum Shield Active", "Monitoring for cryptographic exfiltration patterns.", "low")
        
        return jsonify({"success": True, "message": "Database and AI model successfully initialized and trained."})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/api/admin/export', methods=['GET'])
def admin_export():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    log_quantum_alert(
        "Harvest Now, Decrypt Later (HNDL)",
        "Administrative exfiltration triggered: downloaded full banking security reports.",
        "High",
        "Enforce ML-KEM SSL dual key encapsulation on admin dashboard downloads."
    )
    
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(f"SELECT COUNT(*) FROM users WHERE role = 'customer' {get_source_filter()}")
        total_custs = cursor.fetchone()[0]
        
        cursor.execute(f"SELECT COUNT(*) FROM threat_alerts WHERE 1=1 {get_source_filter()}")
        total_alerts = cursor.fetchone()[0]
        
        cursor.execute(f"SELECT COUNT(*) FROM quantum_alerts WHERE 1=1 {get_source_filter()}")
        total_quantum = cursor.fetchone()[0]
        
        cursor.execute(f"SELECT threat_pattern, COUNT(*) FROM threat_alerts WHERE 1=1 {get_source_filter()} GROUP BY threat_pattern")
        categories = [{"pattern": r[0], "count": r[1]} for r in cursor.fetchall()]
        
        report = {
            "platform_name": "NexusShield XDR",
            "report_type": "Executive Banking Threat Intelligence Summary",
            "generation_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "system_health": "Optimal" if total_alerts < 15 else "Degraded - High Threats",
            "metrics": {
                "total_customers_monitored": total_custs,
                "total_threat_incidents_logged": total_alerts,
                "total_quantum_vulnerabilities": total_quantum
            },
            "threat_distribution": categories,
            "remediation_status": "All critical incidents blocked or placed on hold."
        }
        return jsonify(report)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

# ----------------- SOC DATA IMPORT CENTER ENDPOINT -----------------
@app.route('/api/import', methods=['POST'])
def import_dataset():
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 403
        
    file = request.files.get('file')
    preview_mode = request.args.get('preview', 'false') == 'true'
    
    if not file:
        return jsonify({"error": "No data file uploaded"}), 400
        
    filename = file.filename
    try:
        if filename.endswith('.csv'):
            df = pd.read_csv(file)
        elif filename.endswith('.xlsx'):
            df = pd.read_excel(file)
        else:
            return jsonify({"error": "Unsupported file format. Only Excel (.xlsx) and CSV (.csv) logs are supported."}), 400
    except Exception as e:
        return jsonify({"error": f"Failed to parse spreadsheet: {str(e)}"}), 400
        
    # Standard field mapping dictionaries
    required_fields = {
        'login_timestamp': ['login timestamp', 'login_time', 'login time', 'timestamp', 'login_timestamp'],
        'ip_address': ['ip address', 'ip_address', 'ip', 'ipaddress'],
        'device': ['device', 'device name', 'device_name'],
        'browser': ['browser'],
        'operating_system': ['operating system', 'operating_system', 'os'],
        'login_location': ['login location', 'login_location', 'location', 'city'],
        'failed_login_attempts': ['failed login attempts', 'failed_login_attempts', 'failed attempts', 'failed_attempts', 'failures'],
        'session_status': ['session status', 'session_status', 'session_state', 'login_status', 'login status', 'status'],
        'transaction_timestamp': ['transaction timestamp', 'transaction_timestamp', 'transaction time', 'transaction_time', 'tx_time', 'txn_time'],
        'transaction_amount': ['transaction amount', 'transaction_amount', 'amount', 'tx_amount', 'value'],
        'receiver': ['receiver', 'receiver name', 'receiver_name', 'beneficiary'],
        'payment_method': ['payment method', 'payment_method', 'method'],
        'transaction_type': ['transaction type', 'transaction_type', 'type', 'tx_type'],
        'transaction_location': ['transaction location', 'transaction_location', 'tx_location']
    }
    
    # Custom customer identifiers mappings
    customer_name_keys = ['customer name', 'customer_name', 'name', 'full name', 'full_name', 'client']
    customer_email_keys = ['customer email', 'customer_email', 'email', 'email address', 'email_address']
    customer_mobile_keys = ['customer mobile', 'customer_mobile', 'mobile', 'phone', 'phone number', 'mobile_number']
    
    column_map = {}
    missing_cols = []
    
    # Match headers
    for field, aliases in required_fields.items():
        matched = None
        for col in df.columns:
            if col.lower().strip() in aliases:
                matched = col
                break
        if matched is not None:
            column_map[field] = matched
        else:
            missing_cols.append(field)
            
    if missing_cols:
        return jsonify({
            "error": "Missing required telemetry or transactional columns.",
            "missing_columns": missing_cols,
            "help": "Please ensure your spreadsheet contains header tags representing: Login Timestamp, IP, Device, Browser, OS, Location, Failed Attempts, Status, Transaction Time, Amount, Receiver, Payment Method, Type."
        }), 400

    # Optional fields mappings
    name_col = next((c for c in df.columns if c.lower().strip() in customer_name_keys), None)
    email_col = next((c for c in df.columns if c.lower().strip() in customer_email_keys), None)
    mobile_col = next((c for c in df.columns if c.lower().strip() in customer_mobile_keys), None)

    # 1. Preview Mode Execution
    if preview_mode:
        preview_rows = []
        total_errors = 0
        
        # Pull max 100 rows for verification preview
        preview_limit_df = df.head(100).replace({np.nan: None})
        
        for idx, row in preview_limit_df.iterrows():
            row_dict = {}
            invalid_fields = []
            
            # Map canonical fields
            for field, col_name in column_map.items():
                val = row[col_name]
                row_dict[field] = val
                
                # Check for empty cells
                if val is None or str(val).strip() == "":
                    invalid_fields.append(field)
                    continue
                    
                # Validate specific data types
                if field == 'transaction_amount':
                    try:
                        amt = float(val)
                        if amt < 0:
                            invalid_fields.append(field)
                    except ValueError:
                        invalid_fields.append(field)
                elif field == 'failed_login_attempts':
                    try:
                        int(val)
                    except ValueError:
                        invalid_fields.append(field)
                        
            # Map customer attributes
            row_dict['name'] = row[name_col] if name_col else f"Imported User {idx+1}"
            row_dict['email'] = row[email_col] if email_col else f"imported.user{idx+1}@nexusshield.com"
            
            total_errors += len(invalid_fields)
            row_dict['_invalid_fields'] = invalid_fields
            preview_rows.append(row_dict)
            
        return jsonify({
            "columns": list(column_map.keys()),
            "rows": preview_rows,
            "total_records": len(df),
            "errors_count": total_errors,
            "is_valid": total_errors == 0
        })

    # 2. Database Import & AI Engine Analysis Execution
    conn = get_db_connection()
    cursor = conn.cursor()
    
    imported_count = 0
    df = df.replace({np.nan: None})
    
    try:
        # Loop every spreadsheet record row
        for idx, row in df.iterrows():
            # Validate required fields are not empty
            row_valid = True
            for field, col_name in column_map.items():
                if row[col_name] is None or str(row[col_name]).strip() == "":
                    row_valid = False
                    break
            if not row_valid:
                continue # Skip corrupt lines
                
            # Values extraction
            login_time = str(row[column_map['login_timestamp']])
            ip = str(row[column_map['ip_address']])
            dev = str(row[column_map['device']])
            browser = str(row[column_map['browser']])
            os_name = str(row[column_map['operating_system']])
            login_loc = str(row[column_map['login_location']])
            failed_attempts = int(row[column_map['failed_login_attempts']])
            session_status = str(row[column_map['session_status']])
            
            tx_time = str(row[column_map['transaction_timestamp']])
            tx_amount = float(row[column_map['transaction_amount']])
            receiver = str(row[column_map['receiver']])
            pay_method = str(row[column_map['payment_method']])
            txn_type = str(row[column_map['transaction_type']])
            tx_loc = str(row[column_map['transaction_location']])
            
            cust_name = str(row[name_col]) if name_col and row[name_col] else f"Imported User {idx+1}"
            cust_email = str(row[email_col]) if email_col and row[email_col] else f"imported.user{idx+1}_{random.randint(1000, 9999)}@nexusshield.com"
            cust_mobile = str(row[mobile_col]) if mobile_col and row[mobile_col] else "+1-555-0000"
            
            # Find or insert customer
            cursor.execute("SELECT id, name FROM users WHERE email = ?", (cust_email,))
            c_row = cursor.fetchone()
            if c_row:
                customer_id = c_row[0]
            else:
                hashed_pw = generate_password_hash("password123")
                cursor.execute("""
                    INSERT INTO users (name, email, mobile_number, password_hash, role, is_imported)
                    VALUES (?, ?, ?, ?, 'customer', 1)
                """, (cust_name, cust_email, cust_mobile, hashed_pw))
                customer_id = cursor.lastrowid
                
                # Create profile preferences baseline
                cursor.execute("""
                    INSERT INTO customer_profiles (customer_id, normal_login_location, preferred_device, preferred_browser, avg_transaction_amount, is_imported)
                    VALUES (?, ?, ?, ?, ?, 1)
                """, (customer_id, login_loc, dev, browser, tx_amount))
                
            # Log login log telemetry (marked as imported)
            net_type = 'VPN' if 'vpn' in login_loc.lower() or 'vpn' in ip.lower() else 'Wi-Fi'
            cursor.execute("""
                INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation, is_imported)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 15, ?, '0.0, 0.0', 1)
            """, (customer_id, login_time, login_loc, ip, browser, os_name, dev, failed_attempts, net_type, session_status))
            login_id = cursor.lastrowid
            
            # 3. Call AI Correlation Engine on this specific record
            login_details = {
                'login_location': login_loc, 'device': dev, 'browser': browser,
                'login_time': login_time, 'failed_login_attempts': failed_attempts,
                'network_type': net_type
            }
            transaction_details = {
                'amount': tx_amount, 'receiver': receiver, 'location': tx_loc, 'type': txn_type
            }
            
            ai_result = ai_engine.analyze_behavior(customer_id, login_details, transaction_details)
            
            # Map status
            tx_status = 'Approved'
            if ai_result['risk_score'] > 70:
                tx_status = 'Blocked'
            elif ai_result['risk_score'] > 30:
                tx_status = 'Held'
                
            # Log transaction
            tx_id = f"TXN{random.randint(100000, 999999)}"
            cursor.execute("""
                INSERT INTO transactions (customer_id, login_id, transaction_id, amount, transaction_type, sender, receiver, location, transaction_time, payment_method, status, is_imported)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """, (customer_id, login_id, tx_id, tx_amount, txn_type, cust_name, receiver, tx_loc, tx_time, pay_method, tx_status))
            txn_db_id = cursor.lastrowid
            
            # If anomalous, insert into threat_alerts and timelines
            if tx_status in ['Blocked', 'Held']:
                cursor.execute("""
                    INSERT INTO threat_alerts (customer_id, login_id, transaction_id, risk_score, confidence_score, similarity_score, drift_score, threat_pattern, explainable_ai, action_taken, status, is_imported)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', 1)
                """, (customer_id, login_id, txn_db_id, ai_result['risk_score'], ai_result['confidence_score'], ai_result['similarity_score'], ai_result['drift_score'], ai_result['threat_pattern'], json.dumps(ai_result['explanations']), ai_result['action_taken']))
                alert_id = cursor.lastrowid
                
                steps = [
                    f"Customer logged in from {login_loc} using {dev}.",
                    f"Transaction request logged: {txn_type} of ${tx_amount:.2f} to {receiver}.",
                    f"Behavior Engine drift calculated at {ai_result['drift_score']}% mismatch.",
                    f"Threat pattern flagged: {ai_result['threat_pattern']}.",
                    f"Decision Engine recommended policy: {ai_result['action_taken']}."
                ]
                for idx, step_desc in enumerate(steps):
                    cursor.execute("""
                        INSERT INTO threat_timelines (alert_id, event_time, event_description, step_order, is_imported)
                        VALUES (?, ?, ?, ?, 1)
                    """, (alert_id, datetime.now().strftime("%I:%M %p"), step_desc, idx + 1))
                    
                add_notification(
                    ai_result['threat_pattern'].upper().replace(' ', '_'),
                    f"Imported Threat: {ai_result['threat_pattern']}",
                    f"User {cust_name} transfer of ${tx_amount:.2f} flagged as {tx_status}.",
                    "high" if tx_status == 'Blocked' else "medium"
                )
                
            # Quantum indicators logs for state-sponsored or exfiltration profiles
            if "hndl" in ai_result['threat_pattern'].lower() or tx_amount > 20000:
                cursor.execute("""
                    INSERT INTO quantum_alerts (event_time, indicator, details, risk_level, readiness_status, recommendation, status, customer_id, is_imported)
                    VALUES (?, 'Harvest Now, Decrypt Later (HNDL)', 'Bulk scraping or large cryptographic data exfiltrations logged in external dataset imports.', 'Critical', 'Vulnerable', 'Enforce post-quantum ML-KEM encapsulation standards.', 'Active', ?, 1)
                """, (tx_time, customer_id))
                q_alert_id = cursor.lastrowid
                
                steps_q = [
                    "Exfiltration telemetry parsed from uploaded banking logs.",
                    "Anomalous query volume or key grab signatures matching state-sponsored HNDL indicator."
                ]
                for idx, step_q_desc in enumerate(steps_q):
                    cursor.execute("""
                        INSERT INTO threat_timelines (quantum_alert_id, event_time, event_description, step_order, is_imported)
                        VALUES (?, ?, ?, ?, 1)
                    """, (q_alert_id, datetime.now().strftime("%I:%M %p"), step_q_desc, idx + 1))
                    
            conn.commit()
            imported_count += 1
            
        # Audit Log Sensor (administrative exfiltration monitoring)
        log_quantum_alert(
            "Suspicious Administrative Action",
            f"Successfully processed Data Import Center dataset. Imported {imported_count} records.",
            "Medium",
            "Audit administrator sessions when bulk file imports are uploaded."
        )
        
        return jsonify({
            "success": True,
            "message": f"Successfully processed dataset. Imported {imported_count} valid client entries.",
            "imported_count": imported_count,
            "total_records": len(df)
        })
        
    except Exception as e:
        conn.rollback()
        return jsonify({"error": f"Database import aborted: {str(e)}"}), 500
    finally:
        conn.close()

if __name__ == '__main__':
    init_db()
    app.run(debug=False, port=5001)
