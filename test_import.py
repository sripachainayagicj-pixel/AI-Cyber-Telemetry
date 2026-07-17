import os
import requests
import sqlite3

BASE_URL = "http://127.0.0.1:5001"
CSV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "imported_logs.csv")
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "nexusshield.db")

def test_importer_endpoints():
    print("==================================================")
    print("STARTING DATA IMPORT CENTER INTEGRATION TESTS")
    print("==================================================")

    # 1. Initialize session and login
    print("\n[Step 1] Logging in as Admin...")
    session = requests.Session()
    login_data = {
        "email": "admin@nexusshield.com",
        "password": "admin123"
    }
    res = session.post(f"{BASE_URL}/admin/login", data=login_data, allow_redirects=False)
    if res.status_code != 302:
        print("FAIL: Admin authentication failed! Status code: {}".format(res.status_code))
        return
    print("SUCCESS: Admin session authenticated.")

    # 2. Test Preview
    print("\n[Step 2] Testing Preview Endpoint (?preview=true)...")
    with open(CSV_PATH, 'rb') as f:
        files = {'file': f}
        res_preview = session.post(f"{BASE_URL}/api/import?preview=true", files=files)
        
    print("Status:", res_preview.status_code)
    try:
        preview_data = res_preview.json()
        print("Preview Response Columns:", preview_data.get("columns"))
        print("Preview Errors Count:", preview_data.get("errors_count"))
        print("Preview Total Records:", preview_data.get("total_records"))
        assert preview_data.get("total_records") == 3, "Expected 3 records"
        assert preview_data.get("errors_count") == 0, "Expected 0 validation errors"
        print("SUCCESS: Preview endpoint validated correctly.")
    except Exception as e:
        print("FAIL: Preview error: {}".format(e))
        return

    # 3. Test Import Execution
    print("\n[Step 3] Executing File Import (?preview=false)...")
    # Reset database first to clear past imports
    session.post(f"{BASE_URL}/api/admin/reset")
    
    with open(CSV_PATH, 'rb') as f:
        files = {'file': f}
        res_import = session.post(f"{BASE_URL}/api/import?preview=false", files=files)
        
    print("Status:", res_import.status_code)
    try:
        import_data = res_import.json()
        print("Import Message:", import_data.get("message"))
        print("Imported Count:", import_data.get("imported_count"))
        assert import_data.get("imported_count") == 3, "Expected 3 imported rows"
        print("SUCCESS: Import execution completed successfully.")
    except Exception as e:
        print("FAIL: Import execution error: {}".format(e))
        return

    # 4. Verify Database Records
    print("\n[Step 4] Checking SQLite Database for 'is_imported' = 1 tags...")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Check users
    cursor.execute("SELECT * FROM users WHERE is_imported = 1")
    imported_users = [dict(r) for r in cursor.fetchall()]
    print("Imported Users found in DB:", len(imported_users))
    for u in imported_users:
        print(" - Name: {}, Email: {}, Role: {}".format(u['name'], u['email'], u['role']))
        
    # Check transactions
    cursor.execute("SELECT * FROM transactions WHERE is_imported = 1")
    imported_txns = [dict(r) for r in cursor.fetchall()]
    print("Imported Transactions found in DB:", len(imported_txns))
    for t in imported_txns:
        print(" - ID: {}, Sender: {}, Receiver: {}, Amount: {}, Status: {}".format(t['transaction_id'], t['sender'], t['receiver'], t['amount'], t['status']))
        
    # Check threat alerts
    cursor.execute("SELECT * FROM threat_alerts WHERE is_imported = 1")
    imported_alerts = [dict(r) for r in cursor.fetchall()]
    print("Imported AI Threat Alerts generated in DB:", len(imported_alerts))
    for a in imported_alerts:
        print(" - Threat Pattern: {}, Risk: {}%, Action: {}".format(a['threat_pattern'], a['risk_score'], a['action_taken']))
        
    conn.close()
    
    assert len(imported_users) > 0, "Expected at least 1 imported user"
    assert len(imported_txns) == 3, "Expected exactly 3 imported transactions"
    assert len(imported_alerts) >= 1, "Expected at least 1 generated threat alert"
    print("\nSUCCESS: Database entries verified correctly!")
    
    print("\n==================================================")
    print("ALL IMPORT CENTER INTEGRATION TESTS PASSED!")
    print("==================================================")

if __name__ == '__main__':
    test_importer_endpoints()
