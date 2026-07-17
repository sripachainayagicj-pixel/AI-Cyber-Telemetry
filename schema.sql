-- NexusShield XDR SQLite Schema (Live User Database with Importer support)

-- 1. Users Table (Supports Customers & Admins)
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    mobile_number TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer', -- 'customer' or 'admin'
    is_imported INTEGER DEFAULT 0, -- 0 = Demo Data, 1 = Imported Data
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. Customer Behavioral Profiles (Normal Baselines)
CREATE TABLE IF NOT EXISTS customer_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL UNIQUE,
    normal_login_location TEXT,
    preferred_device TEXT,
    preferred_browser TEXT,
    login_time_start TEXT DEFAULT '08:00',
    login_time_end TEXT DEFAULT '22:00',
    avg_transaction_amount REAL DEFAULT 0.0,
    spending_pattern TEXT DEFAULT 'Moderate', -- 'Conservative', 'Moderate', 'High-Volume'
    transaction_frequency INTEGER DEFAULT 0,
    frequently_used_receivers TEXT DEFAULT '[]', -- JSON array of receiver names
    monthly_behavior_pattern TEXT DEFAULT '{}', -- JSON representation
    is_imported INTEGER DEFAULT 0,
    FOREIGN KEY(customer_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 3. Login Logs Table (Cybersecurity Telemetry)
CREATE TABLE IF NOT EXISTS login_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    login_location TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    browser TEXT NOT NULL,
    operating_system TEXT NOT NULL,
    device TEXT NOT NULL,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    network_type TEXT NOT NULL, -- 'Wi-Fi', 'Cellular', 'VPN', 'Corporate'
    session_duration INTEGER NOT NULL, -- in minutes
    login_status TEXT NOT NULL, -- 'Success', 'Failed', 'Blocked'
    geolocation TEXT NOT NULL, -- 'latitude, longitude'
    is_imported INTEGER DEFAULT 0,
    FOREIGN KEY(customer_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 4. Transactions Table (Banking Transaction Behaviour)
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    login_id INTEGER, -- Link to login session telemetry for correlation
    transaction_id TEXT NOT NULL UNIQUE,
    amount REAL NOT NULL,
    transaction_type TEXT NOT NULL, -- 'Transfer', 'Withdrawal', 'Payment', 'Deposit'
    sender TEXT NOT NULL,
    receiver TEXT NOT NULL,
    location TEXT NOT NULL,
    transaction_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    payment_method TEXT NOT NULL, -- 'Wire Transfer', 'Debit Card', 'Credit Card', 'Mobile Wallet'
    status TEXT NOT NULL, -- 'Approved', 'Blocked', 'Pending', 'Held'
    is_imported INTEGER DEFAULT 0,
    FOREIGN KEY(customer_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(login_id) REFERENCES login_logs(id) ON DELETE SET NULL
);

-- 5. Threat Alerts Table (Correlated AI Threat Intel)
CREATE TABLE IF NOT EXISTS threat_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    login_id INTEGER,
    transaction_id INTEGER,
    risk_score INTEGER NOT NULL,
    confidence_score INTEGER NOT NULL,
    similarity_score INTEGER NOT NULL,
    drift_score INTEGER NOT NULL,
    threat_pattern TEXT NOT NULL, -- e.g. 'Impossible Travel', 'Account Takeover', etc.
    explainable_ai TEXT NOT NULL, -- JSON array of string reasons
    action_taken TEXT NOT NULL,   -- e.g. 'Freeze Account', 'Request Face Auth'
    status TEXT NOT NULL DEFAULT 'Active', -- 'Active', 'Resolved', 'Investigating'
    is_imported INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(customer_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(login_id) REFERENCES login_logs(id) ON DELETE SET NULL,
    FOREIGN KEY(transaction_id) REFERENCES transactions(id) ON DELETE SET NULL
);

-- 6. Quantum Alerts Table
CREATE TABLE IF NOT EXISTS quantum_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    indicator TEXT NOT NULL, -- e.g. 'Harvest Now, Decrypt Later (HNDL)'
    details TEXT NOT NULL,
    risk_level TEXT NOT NULL, -- 'Low', 'Medium', 'High', 'Critical'
    readiness_status TEXT NOT NULL, -- 'Vulnerable', 'Under Review', 'Mitigated'
    recommendation TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Active',
    customer_id INTEGER, -- Optional link to a specific customer if involved
    is_imported INTEGER DEFAULT 0,
    FOREIGN KEY(customer_id) REFERENCES users(id) ON DELETE SET NULL
);

-- 7. Threat Timelines Table
CREATE TABLE IF NOT EXISTS threat_timelines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    quantum_alert_id INTEGER,
    event_time TEXT NOT NULL, -- string representation formatted for timeline display
    event_description TEXT NOT NULL,
    step_order INTEGER NOT NULL,
    is_imported INTEGER DEFAULT 0,
    FOREIGN KEY(alert_id) REFERENCES threat_alerts(id) ON DELETE CASCADE,
    FOREIGN KEY(quantum_alert_id) REFERENCES quantum_alerts(id) ON DELETE CASCADE
);
