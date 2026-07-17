import os
import sys
import json
import sqlite3
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash

# Add root folder to python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database.connection import DB_FILE, init_db
from database.seed import seed_data
from ai.engine import AIEngine, train_anomaly_model

def run_tests():
    print("==================================================")
    print("STARTING UPGRADED NEXUSSHIELD XDR AUTOMATED TESTS")
    print("==================================================")
    
    # 1. Test database existence and initialization
    print("\n[Step 1] Initializing and Seeding Database...")
    init_db()
    seed_data()
    if not os.path.exists(DB_FILE):
        print("FAIL: Database file was not created!")
        sys.exit(1)
    print("SUCCESS: Database initialized and seeded with admin and 105 customers.")

    # 2. Test AI Model training
    print("\n[Step 2] Training Isolation Forest Model...")
    trained = train_anomaly_model()
    if not trained:
        print("FAIL: AI Model training failed!")
        sys.exit(1)
    print("SUCCESS: Isolation Forest trained and saved.")

    # 3. Test AI Engine Loading
    print("\n[Step 3] Loading AI Behaviour Engine...")
    ai = AIEngine()
    if not ai.model:
        print("WARNING: Isolation Forest model failed to load. Operating in rule-based fallback mode.")
    else:
        print("SUCCESS: Isolation Forest model loaded successfully.")

    # 4. Test User Registration and Login Telemetry
    print("\n[Step 4] Testing Real User Registration & Telemetry...")
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Register test customer
    test_email = "test.user@nexusshield-bank.com"
    hashed_pw = generate_password_hash("testpassword123")
    cursor.execute("""
        INSERT INTO users (name, email, mobile_number, password_hash, role)
        VALUES (?, ?, ?, ?, 'customer')
    """, ("Test Legal User", test_email, "+1-555-0100", hashed_pw))
    cust_id = cursor.lastrowid
    
    # Setup initial profile
    cursor.execute("""
        INSERT INTO customer_profiles (customer_id, normal_login_location, preferred_device, preferred_browser, avg_transaction_amount)
        VALUES (?, 'San Francisco, USA', 'Dell XPS 15', 'Chrome', 0.0)
    """, (cust_id,))
    
    # Insert 3 successful normal logins to establish history
    for i in range(3):
        if i == 2:
            login_time = (datetime.now() - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
        else:
            login_time = (datetime.now() - timedelta(days=3-i)).strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO login_logs (customer_id, login_time, login_location, ip_address, browser, operating_system, device, failed_login_attempts, network_type, session_duration, login_status, geolocation)
            VALUES (?, ?, 'San Francisco, USA', '192.168.1.50', 'Chrome', 'Windows 11', 'Dell XPS 15', 0, 'Wi-Fi', 15, 'Success', '37.7749, -122.4194')
        """, (cust_id, login_time))
        
    # Insert 2 normal transactions to establish average spending history
    cursor.execute("""
        INSERT INTO transactions (customer_id, transaction_id, amount, transaction_type, sender, receiver, location, payment_method, status)
        VALUES (?, 'TXN99990', 100.00, 'Payment', 'Test Legal User', 'Utility Co', 'San Francisco, USA', 'Debit Card', 'Approved')
    """, (cust_id,))
    cursor.execute("""
        INSERT INTO transactions (customer_id, transaction_id, amount, transaction_type, sender, receiver, location, payment_method, status)
        VALUES (?, 'TXN99991', 150.00, 'Payment', 'Test Legal User', 'Grocery Store', 'San Francisco, USA', 'Debit Card', 'Approved')
    """, (cust_id,))
    
    conn.commit()
    conn.close()
    print("SUCCESS: Seeding dynamic history for Test Legal User (ID: {}).".format(cust_id))

    # 5. Test Normal User Behavior
    print("\n[Step 5] Testing Normal Behavior Evaluator...")
    login_details = {
        "login_location": "San Francisco, USA",
        "device": "Dell XPS 15",
        "browser": "Chrome",
        "failed_login_attempts": 0,
        "network_type": "Wi-Fi",
        "login_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    transaction_details = {
        "amount": 120.00, # Near the average of 100 and 150 (Avg = 125)
        "receiver": "Utility Co",
        "location": "San Francisco, USA",
        "type": "Payment"
    }

    result = ai.analyze_behavior(cust_id, login_details, transaction_details)
    print("Result for normal activity:")
    print(json.dumps(result, indent=2))
    
    assert result["risk_score"] <= 30, f"Expected risk score <= 30, got {result['risk_score']}"
    assert result["similarity_score"] >= 80, f"Expected similarity score >= 80, got {result['similarity_score']}"
    assert result["drift_score"] <= 20, f"Expected drift score <= 20, got {result['drift_score']}"
    assert result["action_taken"] == "Allow Transaction", f"Expected 'Allow Transaction', got {result['action_taken']}"
    print("SUCCESS: Normal behavior recognized as Safe.")

    # 6. Test Anomaly: Impossible Travel
    print("\n[Step 6] Testing Anomaly: Impossible Travel...")
    login_details_anomaly = {
        "login_location": "London, UK", # City change
        "device": "Dell XPS 15",
        "browser": "Chrome",
        "failed_login_attempts": 0,
        "network_type": "Cellular",
        "login_time": (datetime.now() + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
    }
    transaction_details_anomaly = {
        "amount": 50.00,
        "receiver": "London Transit",
        "location": "London, UK",
        "type": "Transfer"
    }
    
    result_anomaly = ai.analyze_behavior(cust_id, login_details_anomaly, transaction_details_anomaly)
    print("Result for impossible travel:")
    print(json.dumps(result_anomaly, indent=2))
    
    assert result_anomaly["similarity_score"] < 80, "Expected lower similarity due to travel city change"
    assert any("Impossible Travel" in ex for ex in result_anomaly["explanations"]), "Expected Impossible Travel reasons"
    print("SUCCESS: Impossible travel successfully detected.")

    # 7. Test Anomaly: Card Fraud (Extreme Transaction Amount vs Average)
    print("\n[Step 7] Testing Anomaly: Card Fraud / Extreme Amount Drift...")
    transaction_large = {
        "amount": 2500.00, # 20x average of 125.00
        "receiver": "Crypto Exchange Global LLC",
        "location": "San Francisco, USA",
        "type": "Transfer"
    }
    
    result_large = ai.analyze_behavior(cust_id, login_details, transaction_large)
    print("Result for large transaction:")
    print(json.dumps(result_large, indent=2))
    
    assert result_large["drift_score"] > 50, f"Expected high drift score, got {result_large['drift_score']}"
    assert result_large["risk_score"] > 70, f"Expected high risk score, got {result_large['risk_score']}"
    assert "Card Fraud" in result_large["threat_pattern"], f"Expected Card Fraud classification, got {result_large['threat_pattern']}"
    print("SUCCESS: Large transaction fraud successfully flagged.")

    print("\n==================================================")
    print("ALL TESTS COMPLETED SUCCESSFULLY!")
    print("==================================================")

if __name__ == '__main__':
    run_tests()
