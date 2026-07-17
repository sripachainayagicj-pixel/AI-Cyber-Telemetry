import os
import json
import sqlite3
import pandas as pd
import numpy as np
import joblib
from datetime import datetime
from sklearn.ensemble import IsolationForest

MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'models')
MODEL_PATH = os.path.join(MODEL_DIR, 'anomaly_model.joblib')
DB_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'nexusshield.db')

def get_db_conn():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def extract_features_from_db():
    """
    Extracts historical login and transaction data to build a feature matrix.
    Computes user baseline features dynamically using Pandas.
    """
    if not os.path.exists(DB_FILE):
        return None
        
    conn = get_db_conn()
    
    # Query logins (demo only)
    logins_df = pd.read_sql_query("""
        SELECT id, customer_id, login_time, login_location, device, browser, failed_login_attempts, network_type
        FROM login_logs WHERE is_imported = 0
    """, conn)
    
    # Query transactions (demo only)
    txns_df = pd.read_sql_query("""
        SELECT login_id, amount FROM transactions WHERE is_imported = 0
    """, conn)
    
    conn.close()
    
    if logins_df.empty:
        return None
        
    # Merge logins with transactions
    df = pd.merge(logins_df, txns_df, left_on='id', right_on='login_id', how='left')
    df['amount'] = df['amount'].fillna(0.0)
    
    # Calculate user baselines in Pandas
    features = []
    
    for customer_id, group in df.groupby('customer_id'):
        # Mode device, browser, location from successful logins
        success_logins = group[group['failed_login_attempts'] == 0]
        if success_logins.empty:
            success_logins = group
            
        mode_device = success_logins['device'].mode().iloc[0] if not success_logins['device'].mode().empty else group['device'].iloc[0]
        mode_browser = success_logins['browser'].mode().iloc[0] if not success_logins['browser'].mode().empty else group['browser'].iloc[0]
        mode_location = success_logins['login_location'].mode().iloc[0] if not success_logins['login_location'].mode().empty else group['login_location'].iloc[0]
        
        # Average transaction amount
        tx_group = group[group['amount'] > 0]
        avg_amount = tx_group['amount'].mean() if not tx_group.empty else 100.0
        
        for _, row in group.iterrows():
            try:
                dt = datetime.strptime(row['login_time'], "%Y-%m-%d %H:%M:%S")
                hour = dt.hour + dt.minute / 60.0
            except Exception:
                hour = 12.0
                
            amount_ratio = row['amount'] / avg_amount if avg_amount > 0 else 1.0
            is_new_device = 0 if row['device'] == mode_device else 1
            is_new_browser = 0 if row['browser'] == mode_browser else 1
            is_new_location = 0 if row['login_location'] == mode_location else 1
            failed_attempts = float(row['failed_login_attempts'])
            is_vpn = 1 if row['network_type'] == 'VPN' else 0
            
            features.append([
                hour,
                row['amount'],
                amount_ratio,
                is_new_device,
                is_new_browser,
                is_new_location,
                failed_attempts,
                is_vpn
            ])
            
    return np.array(features)

def train_anomaly_model():
    """
    Trains the Isolation Forest model and saves it.
    """
    X = extract_features_from_db()
    if X is None or len(X) < 10:
        print("Insufficient historical data to train Isolation Forest model.")
        return False
        
    print(f"Training Isolation Forest with {len(X)} records...")
    # Model detects anomalies among patterns
    clf = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    clf.fit(X)
    
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(clf, MODEL_PATH)
    print(f"AI Model saved successfully to {MODEL_PATH}")
    return True

class AIEngine:
    def __init__(self):
        self.model = None
        self.load_model()
        
    def load_model(self):
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
            except Exception as e:
                print(f"Failed to load AI model: {e}")
                self.model = None

    def analyze_behavior(self, customer_id, login_details, transaction_details=None):
        """
        Correlates cybersecurity telemetry and banking transaction behavior.
        Builds behavioral profile dynamically from actual user logs.
        """
        conn = get_db_conn()
        cursor = conn.cursor()
        
        # 1. Fetch user's historical successful logins to build dynamic profile
        cursor.execute("""
            SELECT login_location, device, browser, login_time 
            FROM login_logs 
            WHERE customer_id = ? AND login_status = 'Success'
        """, (customer_id,))
        past_logins = [dict(row) for row in cursor.fetchall()]
        
        # Fetch user's historical approved transactions to build dynamic profile
        cursor.execute("""
            SELECT amount, receiver 
            FROM transactions 
            WHERE customer_id = ? AND status = 'Approved'
        """, (customer_id,))
        past_txns = [dict(row) for row in cursor.fetchall()]
        
        # Fetch last login log for impossible travel correlation
        cursor.execute("""
            SELECT login_location, login_time 
            FROM login_logs 
            WHERE customer_id = ? AND login_status = 'Success' 
            ORDER BY login_time DESC LIMIT 1
        """, (customer_id,))
        last_login_row = cursor.fetchone()
        last_login = dict(last_login_row) if last_login_row else None
        
        conn.close()
        
        # Current login metadata
        login_loc = login_details.get('login_location', '')
        login_dev = login_details.get('device', '')
        login_browser = login_details.get('browser', '')
        login_time_str = login_details.get('login_time', datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        failed_logins = login_details.get('failed_login_attempts', 0)
        net_type = login_details.get('network_type', '')
        
        # 2. GRACE PERIOD FOR NEW USERS (Fewer than 2 successful logins in history)
        if len(past_logins) < 2:
            return {
                "risk_score": 0,
                "confidence_score": 70,
                "similarity_score": 100,
                "drift_score": 0,
                "threat_pattern": "Suspicious Login Pattern",
                "explanations": ["New account profile - Grace period active."],
                "action_taken": "Allow Transaction"
            }
            
        # 3. Dynamic Profile Extraction Heuristics
        # Find set of unique devices, browsers, and locations from user history
        past_devices = set(l['device'] for l in past_logins)
        past_browsers = set(l['browser'] for l in past_logins)
        past_locations = set(l['login_location'] for l in past_logins)
        
        # Find normal hours of login (e.g. typical active hours logged)
        past_hours = []
        for l in past_logins:
            try:
                dt_l = datetime.strptime(l['login_time'], "%Y-%m-%d %H:%M:%S")
                past_hours.append(dt_l.hour)
            except Exception:
                pass
        mean_hour = np.mean(past_hours) if past_hours else 12.0
        
        # Mode calculations (preferred device/browser/location)
        device_series = pd.Series([l['device'] for l in past_logins])
        pref_device = device_series.mode().iloc[0] if not device_series.empty else login_dev
        
        browser_series = pd.Series([l['browser'] for l in past_logins])
        pref_browser = browser_series.mode().iloc[0] if not browser_series.empty else login_browser
        
        location_series = pd.Series([l['login_location'] for l in past_logins])
        pref_location = location_series.mode().iloc[0] if not location_series.empty else login_loc
        
        # Average transaction amount
        txn_amounts = [t['amount'] for t in past_txns]
        avg_amt = np.mean(txn_amounts) if txn_amounts else 100.0
        fav_receivers = list(set(t['receiver'] for t in past_txns))
        
        # 4. Calculate Similarity Score %
        sim_score = 0
        reasons_sim = []
        
        # Check current settings against all past settings
        if login_loc in past_locations:
            sim_score += 40
        else:
            reasons_sim.append("Foreign Login Location")
            
        if login_dev in past_devices:
            sim_score += 30
        else:
            reasons_sim.append("New Device Detected")
            
        if login_browser in past_browsers:
            sim_score += 30
        else:
            reasons_sim.append("Unknown Browser Usage")
            
        if net_type == 'VPN':
            sim_score = max(0, sim_score - 20)
            reasons_sim.append("VPN Network Tunneling")
            
        if failed_logins > 0:
            sim_score = max(0, sim_score - (10 * failed_logins))
            reasons_sim.append(f"Failed Login Attempts ({failed_logins})")

        # Check for Impossible Travel correlation
        if last_login and last_login['login_location'] != login_loc:
            try:
                last_time = datetime.strptime(last_login['login_time'], "%Y-%m-%d %H:%M:%S")
                curr_time = datetime.strptime(login_time_str, "%Y-%m-%d %H:%M:%S")
                time_diff = abs((curr_time - last_time).total_seconds()) / 3600.0
                if time_diff < 12:
                    sim_score = max(0, sim_score - 30)
                    reasons_sim.append(f"Impossible Travel: login from {last_login['login_location']} & {login_loc} within {time_diff:.1f} hours")
            except Exception:
                sim_score = max(0, sim_score - 20)
                reasons_sim.append(f"Impossible Travel: login from {last_login['login_location']} & {login_loc}")
                
        # 5. Calculate Drift Score %
        drift_score = 0
        reasons_drift = []
        
        # Time check vs user average hour
        try:
            curr_dt = datetime.strptime(login_time_str, "%Y-%m-%d %H:%M:%S")
            hour_diff = abs(curr_dt.hour - mean_hour)
            if hour_diff > 4 and hour_diff < 20:
                drift_score += 25
                reasons_drift.append("Off-Hours Login Pattern")
        except Exception:
            pass
            
        # Transaction amount / receiver drifts
        txn_amt = 0.0
        if transaction_details:
            txn_amt = float(transaction_details.get('amount', 0.0))
            txn_receiver = transaction_details.get('receiver', '')
            
            if avg_amt > 0:
                amt_ratio = txn_amt / avg_amt
                if amt_ratio > 10:
                    drift_score += 50
                    reasons_drift.append(f"Critical Transaction Amount (${txn_amt:.2f}) vs Avg (${avg_amt:.2f})")
                elif amt_ratio > 3:
                    drift_score += 30
                    reasons_drift.append(f"Unusual Transaction Amount (${txn_amt:.2f}) vs Avg (${avg_amt:.2f})")
                elif amt_ratio > 1.5:
                    drift_score += 15
                    reasons_drift.append(f"Slightly Elevated Transaction Amount (${txn_amt:.2f})")
            
            if txn_receiver and (txn_receiver not in fav_receivers):
                drift_score += 25
                reasons_drift.append(f"Unapproved/New Receiver: {txn_receiver}")
                
            txn_loc = transaction_details.get('location', '')
            if txn_loc and (txn_loc not in past_locations):
                drift_score += 20
                reasons_drift.append("Transaction Location Discrepancy")
                
        drift_score = min(100, drift_score)
        
        # Confidence Score grows with size of successful logs history
        conf_score = min(98, 70 + int(len(past_logins) * 1.5))
        
        # 6. Model Anomaly Prediction
        is_anomaly = False
        if self.model:
            try:
                try:
                    dt = datetime.strptime(login_time_str, "%Y-%m-%d %H:%M:%S")
                    hour = dt.hour + dt.minute / 60.0
                except Exception:
                    hour = 12.0
                
                amt_ratio_val = txn_amt / avg_amt if avg_amt > 0 else 1.0
                is_new_device_val = 1 if login_dev not in past_devices else 0
                is_new_browser_val = 1 if login_browser not in past_browsers else 0
                is_new_location_val = 1 if login_loc not in past_locations else 0
                failed_attempts_val = float(failed_logins)
                is_vpn_val = 1 if net_type == 'VPN' else 0
                
                vector = np.array([[
                    hour,
                    txn_amt,
                    amt_ratio_val,
                    is_new_device_val,
                    is_new_browser_val,
                    is_new_location_val,
                    failed_attempts_val,
                    is_vpn_val
                ]])
                
                pred = self.model.predict(vector)[0]
                is_anomaly = (pred == -1)
            except Exception as e:
                print(f"Error in model inference: {e}")
                is_anomaly = (sim_score < 60) or (drift_score > 40)
        else:
            is_anomaly = (sim_score < 60) or (drift_score > 40)
            
        # Calculate Risk Score
        base_risk = 100 - sim_score
        added_risk = drift_score * 0.8
        risk_score = int((base_risk * 0.5) + (added_risk * 0.5))
        
        if is_anomaly:
            risk_score = max(risk_score, 75)
            
        if failed_logins >= 5:
            risk_score = max(risk_score, 85)
            
        risk_score = min(100, max(0, risk_score))
        
        # 7. Threat Classification
        threat_pattern = "Suspicious Login Pattern"
        if failed_logins >= 5:
            threat_pattern = "Brute Force Login"
        elif failed_logins > 0 and net_type == 'VPN':
            threat_pattern = "Credential Stuffing"
        elif "Impossible Travel" in reasons_sim or (login_loc not in past_locations and transaction_details and transaction_details.get('location') not in past_locations):
            threat_pattern = "Impossible Travel"
        elif risk_score >= 70 and txn_amt > avg_amt * 5:
            threat_pattern = "Card Fraud"
        elif risk_score >= 70 and txn_amt > 9000.0 and txn_amt < 10000.0:
            threat_pattern = "Money Laundering Pattern"
        elif risk_score >= 85 and sim_score < 30:
            threat_pattern = "Account Takeover"
            
        explanations = reasons_sim + reasons_drift
        if not explanations:
            explanations = ["No behavioral deviation detected."]
            
        # 8. Recommendation output mapping
        action = "Allow Transaction"
        if risk_score <= 30:
            action = "Allow Transaction"
        elif risk_score <= 70:
            if "New Device Detected" in explanations or "Unknown Browser Usage" in explanations:
                action = "Send OTP & Request Face Authentication"
            else:
                action = "Hold Transaction & Verify Identity"
        else:
            if threat_pattern in ["Brute Force Login", "Credential Stuffing"]:
                action = "Freeze Account & Notify Security Team"
            elif threat_pattern == "Account Takeover":
                action = "Freeze Account & Notify Customer"
            elif threat_pattern == "Impossible Travel":
                action = "Hold Transaction & Escalate Investigation"
            else:
                action = "Block Transaction & Notify Security Team"
                
        # Return profile diagnostics metrics
        return {
            "risk_score": risk_score,
            "confidence_score": conf_score,
            "similarity_score": sim_score,
            "drift_score": drift_score,
            "threat_pattern": threat_pattern,
            "explanations": explanations,
            "action_taken": action
        }
        
    def _fallback_analysis(self, message):
        return {
            "risk_score": 50,
            "confidence_score": 50,
            "similarity_score": 50,
            "drift_score": 50,
            "threat_pattern": "Suspicious Login Pattern",
            "explanations": [message],
            "action_taken": "Hold Transaction & Verify"
        }

if __name__ == '__main__':
    ai = AIEngine()
    print("AI module loaded successfully.")
