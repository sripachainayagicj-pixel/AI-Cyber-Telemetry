import os
import sys

# Add project root to sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app

# Force propagation of exceptions in Flask test client
app.config['TESTING'] = True
app.config['PROPAGATE_EXCEPTIONS'] = True

client = app.test_client()

# Login as admin
login_res = client.post('/admin/login', data={
    'email': 'admin@nexusshield.com',
    'password': 'admin123'
}, follow_redirects=False)

print("Login status:", login_res.status_code)

# Run import preview
csv_path = os.path.join(os.path.dirname(__file__), "imported_logs.csv")
with open(csv_path, 'rb') as f:
    import_res = client.post('/api/import?preview=false', data={
        'file': (f, 'imported_logs.csv')
    })

print("Import status:", import_res.status_code)
if import_res.status_code != 200:
    print("Response Content:")
    print(import_res.data.decode('utf-8'))
