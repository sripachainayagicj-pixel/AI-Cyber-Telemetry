// NexusShield XDR UI Orchestration

// Global State
const state = {
    activeTab: 'dashboard',
    stats: {},
    notifications: [],
    searchQuery: '',
    alertRefreshInterval: null,
    notifRefreshInterval: null
};

// Document Elements
document.addEventListener('DOMContentLoaded', () => {
    // Hide loading screen
    setTimeout(() => {
        const loader = document.getElementById('loader');
        if (loader) {
            loader.style.opacity = '0';
            loader.style.visibility = 'hidden';
        }
    }, 1200);

    initTabNavigation();
    initGlobalSearch();
    initNotificationBell();
    initSimulators();
    initDataLoaders();
    initImportCenter();
    initSourceFilter();
    
    // Auto-refresh stats and notifications every 6 seconds for dynamic SOC feel
    state.alertRefreshInterval = setInterval(loadDashboardStats, 6000);
    state.notifRefreshInterval = setInterval(loadNotifications, 6000);
});

// 1. Tab Switching
function initTabNavigation() {
    const navItems = document.querySelectorAll('.nav-item');
    const tabViews = document.querySelectorAll('.tab-view');
    const pageTitle = document.getElementById('page-title');

    navItems.forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            const tabName = item.getAttribute('data-tab');
            if (!tabName) return;

            // Remove active classes
            navItems.forEach(nav => nav.classList.remove('active'));
            tabViews.forEach(view => view.classList.remove('active'));

            // Add active class to clicked item
            item.classList.add('active');
            
            // Show corresponding view
            const activeView = document.getElementById(`view-${tabName}`);
            if (activeView) activeView.classList.add('active');

            state.activeTab = tabName;

            // Update page header title
            switch(tabName) {
                case 'dashboard':
                    pageTitle.innerText = "Banking Security Operations Center";
                    loadDashboardStats();
                    break;
                case 'telemetry':
                    pageTitle.innerText = "Cybersecurity Telemetry Stream";
                    loadTelemetry();
                    break;
                case 'transactions':
                    pageTitle.innerText = "Real-Time Transaction Ledger";
                    loadTransactions();
                    break;
                case 'ai-engine':
                    pageTitle.innerText = "AI Behaviour Intelligence Engine";
                    if (window.initAIEngineTab) window.initAIEngineTab();
                    break;
                case 'quantum-shield':
                    pageTitle.innerText = "Quantum Cryptographic Shield";
                    loadQuantumAlerts();
                    break;
                case 'analytics':
                    pageTitle.innerText = "SOC Threat Analytics & Statistics";
                    if (window.renderAnalyticsCharts) window.renderAnalyticsCharts();
                    break;
                case 'admin':
                    pageTitle.innerText = "SOC Administrator Dashboard";
                    loadAdminData();
                    break;
                case 'import-center':
                    pageTitle.innerText = "SOC Data Import Center";
                    break;
            }
        });
    });
}

// 2. Load Stats
async function loadDashboardStats() {
    try {
        const response = await fetch(getUrlWithSource('/api/stats'));
        const data = await response.json();
        if (data.error) throw new Error(data.error);

        state.stats = data;
        
        // Update DOM values
        document.getElementById('stat-customers').innerText = data.total_customers;
        document.getElementById('stat-active').innerText = data.active_users;
        document.getElementById('stat-txns').innerText = `${data.today_transactions} ($${formatCompact(data.today_volume)})`;
        document.getElementById('stat-alerts').innerText = data.fraud_alerts;
        document.getElementById('stat-quantum-alerts').innerText = data.quantum_alerts;
        
        const scoreEl = document.getElementById('stat-intel-score');
        scoreEl.innerText = `${data.threat_intel_score}%`;
        
        // Color code Intel Score
        scoreEl.className = "card-value font-mono";
        if (data.threat_intel_score >= 85) scoreEl.classList.add('text-emerald');
        else if (data.threat_intel_score >= 60) scoreEl.classList.add('text-orange');
        else scoreEl.classList.add('text-red');

        // Also refresh alerts feed if currently on Dashboard
        if (state.activeTab === 'dashboard') {
            loadAlertsFeed();
        }
    } catch(e) {
        console.error("Failed to load dashboard metrics:", e);
    }
}

// 3. Alerts Feed (Dashboard Table)
async function loadAlertsFeed() {
    try {
        const response = await fetch(getUrlWithSource('/api/alerts'));
        const alerts = await response.json();
        
        const tbody = document.getElementById('alerts-feed-body');
        if (!tbody) return;
        
        if (alerts.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted">No security threat logs identified.</td></tr>`;
            return;
        }
        
        tbody.innerHTML = '';
        alerts.slice(0, 10).forEach(alert => {
            const tr = document.createElement('tr');
            
            // Format timestamp
            const dt = new Date(alert.created_at);
            const timeStr = dt.toLocaleTimeString([], {hour: '2-digit', minute:'2-digit', second:'2-digit'});
            
            // Format risk badge
            let riskBadge = '';
            if (alert.risk_score <= 30) riskBadge = `<span class="badge badge-emerald font-mono">${alert.risk_score} (Safe)</span>`;
            else if (alert.risk_score <= 70) riskBadge = `<span class="badge badge-orange font-mono">${alert.risk_score} (Medium)</span>`;
            else riskBadge = `<span class="badge badge-red font-mono">${alert.risk_score} (Critical)</span>`;
            
            // Threat Badge color
            let patternBadge = '';
            if (alert.risk_score > 70) patternBadge = `<span class="badge badge-red">${alert.threat_pattern}</span>`;
            else patternBadge = `<span class="badge badge-orange">${alert.threat_pattern}</span>`;

            tr.innerHTML = `
                <td class="font-mono text-muted">${timeStr}</td>
                <td class="font-bold">${alert.customer_name}</td>
                <td>${patternBadge}</td>
                <td>${riskBadge}</td>
                <td class="font-mono text-cyan">${alert.action_taken}</td>
                <td>
                    <button class="btn btn-sm btn-outline view-intel-btn" data-id="${alert.id}">
                        <i class="fa-solid fa-microscope"></i> Inspect
                    </button>
                </td>
            `;
            tbody.appendChild(tr);
        });

        // Register Inspector Draw Click
        document.querySelectorAll('.view-intel-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const alertId = btn.getAttribute('data-id');
                if (window.openAIEngineDrawer) {
                    window.openAIEngineDrawer(alertId);
                }
            });
        });
    } catch(e) {
        console.error("Failed to load alerts feed:", e);
    }
}

// 4. Telemetry Stream
async function loadTelemetry() {
    try {
        const searchVal = state.searchQuery;
        const status = document.getElementById('telemetry-filter-status').value;
        const loc = document.getElementById('telemetry-filter-loc').value;
        
        let url = getUrlWithSource(`/api/telemetry?search=${encodeURIComponent(searchVal)}&status=${status}&location=${encodeURIComponent(loc)}`);
        const response = await fetch(url);
        const rows = await response.json();
        
        const tbody = document.getElementById('telemetry-table-body');
        if (!tbody) return;
        
        tbody.innerHTML = '';
        if (rows.length === 0) {
            tbody.innerHTML = `<tr><td colspan="9" class="text-center text-muted">No telemetry matches criteria.</td></tr>`;
            return;
        }

        rows.forEach(row => {
            const tr = document.createElement('tr');
            
            let statusBadge = '';
            if (row.login_status === 'Success') statusBadge = `<span class="badge badge-emerald">${row.login_status}</span>`;
            else if (row.login_status === 'Failed') statusBadge = `<span class="badge badge-orange">${row.login_status}</span>`;
            else statusBadge = `<span class="badge badge-red">${row.login_status}</span>`;
            
            const dt = new Date(row.login_time);
            const timeStr = dt.toLocaleString();

            tr.innerHTML = `
                <td class="font-mono text-muted">${timeStr}</td>
                <td class="font-bold">${row.customer_name}</td>
                <td><i class="fa-solid fa-location-dot text-cyan"></i> ${row.login_location}</td>
                <td class="font-mono">${row.ip_address}</td>
                <td>${row.operating_system} <span class="text-muted">(${row.device})</span></td>
                <td>${row.browser}</td>
                <td class="font-mono text-cyan">${row.network_type}</td>
                <td class="text-center font-mono">${row.failed_login_attempts}</td>
                <td>${statusBadge}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch(e) {
        console.error("Failed to load telemetry:", e);
    }
}

// 5. Transaction Ledger
async function loadTransactions() {
    try {
        const searchVal = state.searchQuery;
        const status = document.getElementById('txn-filter-status').value;
        
        let url = getUrlWithSource(`/api/transactions?search=${encodeURIComponent(searchVal)}&status=${status}`);
        const response = await fetch(url);
        const rows = await response.json();
        
        const tbody = document.getElementById('transactions-table-body');
        if (!tbody) return;
        
        tbody.innerHTML = '';
        if (rows.length === 0) {
            tbody.innerHTML = `<tr><td colspan="10" class="text-center text-muted">No transaction logs available.</td></tr>`;
            return;
        }

        rows.forEach(row => {
            const tr = document.createElement('tr');
            
            let statusBadge = '';
            if (row.status === 'Approved') statusBadge = `<span class="badge badge-emerald">${row.status}</span>`;
            else if (row.status === 'Held') statusBadge = `<span class="badge badge-orange">${row.status}</span>`;
            else statusBadge = `<span class="badge badge-red">${row.status}</span>`;
            
            const dt = new Date(row.transaction_time);
            const timeStr = dt.toLocaleString();

            tr.innerHTML = `
                <td class="font-mono text-cyan">${row.transaction_id}</td>
                <td class="font-bold">${row.customer_name}</td>
                <td class="font-bold font-mono">$${row.amount.toFixed(2)}</td>
                <td>${row.transaction_type}</td>
                <td>${row.sender}</td>
                <td>${row.receiver}</td>
                <td><i class="fa-solid fa-map-pin text-orange"></i> ${row.location}</td>
                <td class="font-mono text-muted">${timeStr}</td>
                <td>${row.payment_method}</td>
                <td>${statusBadge}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch(e) {
        console.error("Failed to load transactions:", e);
    }
}

// 6. Quantum Alerts
async function loadQuantumAlerts() {
    try {
        const response = await fetch(getUrlWithSource('/api/quantum/alerts'));
        const alerts = await response.json();
        
        const tbody = document.getElementById('quantum-alerts-table');
        if (!tbody) return;
        
        document.getElementById('q-hndl-count').innerText = alerts.filter(a => a.indicator.includes("HNDL")).length;

        tbody.innerHTML = '';
        if (alerts.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted">Quantum Cryptography Shield is clean.</td></tr>`;
            return;
        }

        alerts.forEach(alert => {
            const tr = document.createElement('tr');
            
            let riskBadge = '';
            if (alert.risk_level === 'Low') riskBadge = `<span class="badge badge-cyan">${alert.risk_level}</span>`;
            else if (alert.risk_level === 'Medium') riskBadge = `<span class="badge badge-orange">${alert.risk_level}</span>`;
            else riskBadge = `<span class="badge badge-red">${alert.risk_level}</span>`;
            
            let stateBadge = '';
            if (alert.readiness_status === 'Mitigated') stateBadge = `<span class="badge badge-emerald">${alert.readiness_status}</span>`;
            else if (alert.readiness_status === 'Under Review') stateBadge = `<span class="badge badge-orange">${alert.readiness_status}</span>`;
            else stateBadge = `<span class="badge badge-red">${alert.readiness_status}</span>`;
            
            const dt = new Date(alert.event_time);
            const timeStr = dt.toLocaleString();

            tr.innerHTML = `
                <td class="font-mono text-muted">${timeStr}</td>
                <td class="font-bold text-orange"><i class="fa-solid fa-atom"></i> ${alert.indicator}</td>
                <td>${riskBadge}</td>
                <td>${stateBadge}</td>
                <td class="font-mono">${alert.recommendation.split('.')[0]}...</td>
                <td>
                    <button class="btn btn-sm btn-outline view-q-timeline-btn" data-id="${alert.id}">
                        <i class="fa-solid fa-timeline"></i> Timeline
                    </button>
                </td>
            `;
            tbody.appendChild(tr);
        });

        // Timeline drawer trigger for Quantum Alerts
        document.querySelectorAll('.view-q-timeline-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const alertId = btn.getAttribute('data-id');
                if (window.openQuantumDrawer) {
                    window.openQuantumDrawer(alertId);
                }
            });
        });
    } catch(e) {
        console.error("Failed to load quantum telemetry:", e);
    }
}

// 7. Live Notification Center Dropdown
function initNotificationBell() {
    const bell = document.getElementById('bell-container');
    const dropdown = document.getElementById('notif-dropdown');
    
    bell.addEventListener('click', (e) => {
        e.stopPropagation();
        dropdown.classList.toggle('active');
    });

    document.addEventListener('click', () => {
        dropdown.classList.remove('active');
    });

    dropdown.addEventListener('click', (e) => {
        e.stopPropagation();
    });

    document.getElementById('clear-notifications').addEventListener('click', (e) => {
        e.preventDefault();
        state.notifications = [];
        updateNotificationsUI();
    });
    
    loadNotifications();
}

async function loadNotifications() {
    try {
        const response = await fetch('/api/notifications');
        const notifs = await response.json();
        
        // Detect if new notification arrived to trigger Toast & audio chime simulation
        if (state.notifications.length > 0 && notifs.length > state.notifications.length) {
            const newNotif = notifs[0];
            showToast(newNotif.title, newNotif.message, newNotif.risk_level);
        }
        
        state.notifications = notifs;
        updateNotificationsUI();
    } catch(e) {
        console.error("Failed to load notifications:", e);
    }
}

function updateNotificationsUI() {
    const countEl = document.getElementById('notification-count');
    const listEl = document.getElementById('notif-list');
    
    const unread = state.notifications.length;
    countEl.innerText = unread;
    countEl.style.display = unread > 0 ? 'inline-block' : 'none';
    
    if (state.notifications.length === 0) {
        listEl.innerHTML = `<div class="p-3 text-center text-muted font-mono" style="padding: 1.5rem; font-size: 0.8rem;">No current alerts. System secure.</div>`;
        return;
    }
    
    listEl.innerHTML = '';
    state.notifications.forEach(notif => {
        const item = document.createElement('div');
        item.className = `notif-item notif-${notif.risk_level || 'low'}`;
        
        let icon = '<i class="fa-solid fa-circle-info text-cyan"></i>';
        if (notif.risk_level === 'high') icon = '<i class="fa-solid fa-circle-exclamation text-red pulse-dot"></i>';
        else if (notif.risk_level === 'medium') icon = '<i class="fa-solid fa-triangle-exclamation text-orange"></i>';

        item.innerHTML = `
            <div class="notif-icon">${icon}</div>
            <div class="notif-content">
                <div class="notif-title">${notif.title}</div>
                <div class="notif-desc">${notif.message}</div>
                <div class="notif-time">${notif.timestamp}</div>
            </div>
        `;
        listEl.appendChild(item);
    });
}

// 8. Global Search/Filter
function initGlobalSearch() {
    const searchInput = document.getElementById('global-search');
    searchInput.addEventListener('input', (e) => {
        state.searchQuery = e.target.value;
        // Refresh whichever view table is currently open
        if (state.activeTab === 'telemetry') loadTelemetry();
        else if (state.activeTab === 'transactions') loadTransactions();
    });
}

// 9. Simulation Actions
function initSimulators() {
    const simButtons = document.querySelectorAll('.sim-btn');
    const statusEl = document.getElementById('sim-status');
    
    simButtons.forEach(btn => {
        btn.addEventListener('click', async () => {
            const attackType = btn.getAttribute('data-type');
            const btnHtml = btn.innerHTML;
            
            // Disable button and show spinner
            btn.disabled = true;
            btn.innerHTML = `<i class="fa-solid fa-gear fa-spin"></i> Launching Attack...`;
            statusEl.innerHTML = `<span>SIMULATOR STATUS: EXECUTING ${attackType.replace('_', ' ').toUpperCase()} CYBER PATHWAY...</span>`;
            
            try {
                const response = await fetch('/api/simulate', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ attack_type: attackType })
                });
                const res = await response.json();
                
                if (res.error) throw new Error(res.error);
                
                // Success feedback
                statusEl.innerHTML = `<span class="text-red">INTRUSION VERIFIED: Flagged ${res.threat_pattern} on ${res.customer_name} (Risk: ${res.risk_score}%)</span>`;
                
                // Show notification immediately
                showToast(`Simulation: ${res.threat_pattern}`, `Correlated anomalous behavior for customer ${res.customer_name}. Status: Blocked.`, 'high');
                
                // Reload dashboard stats
                await loadDashboardStats();
                loadNotifications();
                
                // If the simulation generated an alert_id, automatically slide open the AI Drawer!
                if (res.alert_id && window.openAIEngineDrawer) {
                    setTimeout(() => {
                        window.openAIEngineDrawer(res.alert_id);
                    }, 800);
                } else if (res.quantum_alert_id && window.openQuantumDrawer) {
                    setTimeout(() => {
                        window.openQuantumDrawer(res.quantum_alert_id);
                    }, 800);
                }
            } catch(e) {
                statusEl.innerHTML = `<span class="text-red">SIMULATOR ERROR: ${e.message}</span>`;
                console.error(e);
            } finally {
                // Restore button
                btn.disabled = false;
                btn.innerHTML = btnHtml;
            }
        });
    });
}

// 10. Admin Data Loaders
async function loadAdminData() {
    try {
        const response = await fetch(getUrlWithSource('/api/customers'));
        const list = await response.json();
        
        const tbody = document.getElementById('admin-customers-table');
        if (!tbody) return;
        
        tbody.innerHTML = '';
        list.forEach(c => {
            const tr = document.createElement('tr');
            
            let profileBadge = '';
            if (c.spending_pattern === 'High-Volume') profileBadge = `<span class="badge badge-red">${c.spending_pattern}</span>`;
            else if (c.spending_pattern === 'Moderate') profileBadge = `<span class="badge badge-orange">${c.spending_pattern}</span>`;
            else profileBadge = `<span class="badge badge-cyan">${c.spending_pattern}</span>`;

            tr.innerHTML = `
                <td class="font-mono text-muted">${c.id}</td>
                <td class="font-bold">${c.name}</td>
                <td class="font-mono">${c.email}</td>
                <td><i class="fa-solid fa-location-dot text-cyan"></i> ${c.normal_login_location}</td>
                <td>${profileBadge}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch(e) {
        console.error("Failed to load customer list:", e);
    }
}

function initDataLoaders() {
    // Admin DB Reset Handler
    const resetBtn = document.getElementById('admin-db-reset');
    const resetStatus = document.getElementById('admin-reset-status');
    if (resetBtn) {
        resetBtn.addEventListener('click', async () => {
            if(!confirm("Are you sure you want to restore the default dataset? This will erase simulated threats and retrain the anomaly models.")) return;
            
            resetBtn.disabled = true;
            resetBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Resetting & Retraining...`;
            resetStatus.innerText = "Cleaning tables, seeding 100+ customers, compiling profiles, and executing Scikit-Learn training...";
            
            try {
                const res = await fetch('/api/admin/reset', { method: 'POST' });
                const data = await res.json();
                if (data.success) {
                    resetStatus.innerText = "SUCCESS: Database seeded and Isolation Forest model compiled.";
                    showToast("Database Reset Complete", "Historical data re-seeded and model trained.", "low");
                    loadDashboardStats();
                } else {
                    throw new Error(data.error);
                }
            } catch(e) {
                resetStatus.innerHTML = `<span class="text-red">RESET ERROR: ${e.message}</span>`;
            } finally {
                resetBtn.disabled = false;
                resetBtn.innerText = "Reset & Reseed Database + Retrain AI Model";
            }
        });
    }

    // Admin Report Export Handler
    const exportBtn = document.getElementById('admin-report-export');
    if (exportBtn) {
        exportBtn.addEventListener('click', async () => {
            try {
                const response = await fetch('/api/admin/export');
                const data = await response.json();
                
                // Create a text file and download it
                const blob = new Blob([JSON.stringify(data, null, 2)], {type: "application/json"});
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `nexusshield-xdr-report-${new Date().toISOString().slice(0,10)}.json`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
                showToast("Report Exported", "Threat intelligence JSON report downloaded.", "low");
            } catch(e) {
                console.error("Export failed:", e);
            }
        });
    }

    // Add telemetry log filter event listeners
    document.getElementById('telemetry-filter-status').addEventListener('change', loadTelemetry);
    document.getElementById('telemetry-filter-loc').addEventListener('input', loadTelemetry);
    document.getElementById('txn-filter-status').addEventListener('change', loadTransactions);

    // Initial stats load
    loadDashboardStats();
}

// 11. Toast Notifications Popup
function showToast(title, message, risk_level="low") {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast toast-${risk_level}`;
    
    let icon = '<i class="fa-solid fa-circle-info text-cyan toast-icon"></i>';
    if (risk_level === 'high') icon = '<i class="fa-solid fa-triangle-exclamation text-red toast-icon pulse-dot"></i>';
    else if (risk_level === 'medium') icon = '<i class="fa-solid fa-circle-exclamation text-orange toast-icon"></i>';

    toast.innerHTML = `
        <div class="toast-icon">${icon}</div>
        <div class="toast-body">
            <div class="toast-title">${title}</div>
            <div class="toast-msg">${message}</div>
        </div>
        <div class="toast-close">&times;</div>
    `;

    // Close button
    toast.querySelector('.toast-close').addEventListener('click', () => {
        toast.style.animation = "slideIn 0.3s cubic-bezier(0.16, 1, 0.3, 1) reverse forwards";
        setTimeout(() => toast.remove(), 300);
    });

    // Auto dismiss after 5.5s
    setTimeout(() => {
        if (toast.parentNode) {
            toast.style.animation = "slideIn 0.3s cubic-bezier(0.16, 1, 0.3, 1) reverse forwards";
            setTimeout(() => toast.remove(), 300);
        }
    }, 5500);

    container.appendChild(toast);
}

// Format utility helper (e.g. 150000 -> 150k)
function formatCompact(number) {
    if (number >= 1.0e+6) return (number / 1.0e+6).toFixed(1) + "M";
    if (number >= 1.0e+3) return (number / 1.0e+3).toFixed(1) + "k";
    return number.toFixed(0);
}

// Export functions to global scope
window.loadDashboardStats = loadDashboardStats;
window.showToast = showToast;

// 12. Source Filter Handler
function initSourceFilter() {
    const filterSelect = document.getElementById('soc-source-filter');
    if (!filterSelect) return;
    
    const saved = sessionStorage.getItem('soc_source') || 'demo';
    filterSelect.value = saved;
    
    filterSelect.addEventListener('change', () => {
        sessionStorage.setItem('soc_source', filterSelect.value);
        refreshActiveTab();
        showToast("View Filter Changed", `Displaying data slice: ${filterSelect.value.toUpperCase()}`, "low");
    });
}

function refreshActiveTab() {
    switch(state.activeTab) {
        case 'dashboard':
            loadDashboardStats();
            break;
        case 'telemetry':
            loadTelemetry();
            break;
        case 'transactions':
            loadTransactions();
            break;
        case 'ai-engine':
            if (window.initAIEngineTab) window.initAIEngineTab();
            break;
        case 'quantum-shield':
            loadQuantumAlerts();
            break;
        case 'analytics':
            if (window.renderAnalyticsCharts) window.renderAnalyticsCharts();
            break;
        case 'admin':
            loadAdminData();
            break;
    }
}

function getUrlWithSource(basePath) {
    const filterSelect = document.getElementById('soc-source-filter');
    const source = filterSelect ? filterSelect.value : 'demo';
    const separator = basePath.includes('?') ? '&' : '?';
    return `${basePath}${separator}source=${source}`;
}
window.getUrlWithSource = getUrlWithSource;

// 13. Data Import Center Handlers
let uploadedFile = null;

function initImportCenter() {
    const uploadZone = document.getElementById('upload-zone');
    const fileInput = document.getElementById('import-file-input');
    const fileInfo = document.getElementById('upload-file-info');
    const previewPanel = document.getElementById('preview-panel');
    const validationSummary = document.getElementById('validation-summary');
    const previewTableHeader = document.getElementById('preview-table-header');
    const previewTableBody = document.getElementById('preview-table-body');
    
    const cancelBtn = document.getElementById('cancel-import-btn');
    const executeBtn = document.getElementById('execute-import-btn');
    
    if (!uploadZone) return;
    
    // Drag and Drop
    ['dragenter', 'dragover'].forEach(eventName => {
        uploadZone.addEventListener(eventName, (e) => {
            e.preventDefault();
            uploadZone.classList.add('dragover');
        }, false);
    });
    
    ['dragleave', 'drop'].forEach(eventName => {
        uploadZone.addEventListener(eventName, (e) => {
            e.preventDefault();
            uploadZone.classList.remove('dragover');
        }, false);
    });
    
    uploadZone.addEventListener('drop', (e) => {
        const dt = e.dataTransfer;
        const files = dt.files;
        if (files.length > 0) {
            handleSelectedFile(files[0]);
        }
    });
    
    fileInput.addEventListener('change', (e) => {
        if (fileInput.files.length > 0) {
            handleSelectedFile(fileInput.files[0]);
        }
    });
    
    function handleSelectedFile(file) {
        uploadedFile = file;
        fileInfo.innerText = `SELECTED FILE: ${file.name.toUpperCase()} (${(file.size / 1024).toFixed(1)} KB)`;
        loadPreview(file);
    }
    
    async function loadPreview(file) {
        const formData = new FormData();
        formData.append('file', file);
        
        previewPanel.style.display = 'none';
        validationSummary.innerHTML = `<span><i class="fa-solid fa-spinner fa-spin text-cyan"></i> Running validation checks on spreadsheet...</span>`;
        previewTableBody.innerHTML = '';
        previewTableHeader.innerHTML = '';
        
        try {
            const response = await fetch('/api/import?preview=true', {
                method: 'POST',
                body: formData
            });
            const res = await response.json();
            
            if (res.error) throw new Error(res.error);
            
            previewPanel.style.display = 'block';
            
            if (res.errors_count > 0) {
                validationSummary.className = "validation-summary font-mono has-errors";
                validationSummary.innerHTML = `
                    <div class="text-red" style="font-weight: bold;"><i class="fa-solid fa-circle-xmark"></i> Validation Warnings: ${res.errors_count} formatting issues identified.</div>
                    <div style="font-size: 0.75rem; margin-top: 0.25rem;" class="text-muted">Empty or corrupt cells are highlighted in red and will be skipped during execution.</div>
                `;
            } else {
                validationSummary.className = "validation-summary font-mono";
                validationSummary.innerHTML = `
                    <div class="text-emerald" style="font-weight: bold;"><i class="fa-solid fa-circle-check"></i> Spreadsheet Structure Verified: 0 issues found in first 100 rows.</div>
                    <div style="font-size: 0.75rem; margin-top: 0.25rem;" class="text-muted">Total records detected: ${res.total_records} rows. Ready for import and AI correlation analysis.</div>
                `;
            }
            
            previewTableHeader.innerHTML = '';
            res.columns.forEach(col => {
                const th = document.createElement('th');
                th.innerText = col.toUpperCase().replace('_', ' ');
                previewTableHeader.appendChild(th);
            });
            const thName = document.createElement('th');
            thName.innerText = "CLIENT NAME";
            previewTableHeader.appendChild(thName);
            
            previewTableBody.innerHTML = '';
            res.rows.forEach(row => {
                const tr = document.createElement('tr');
                
                res.columns.forEach(field => {
                    const td = document.createElement('td');
                    td.innerText = row[field] !== null ? row[field] : '';
                    if (row._invalid_fields.includes(field)) {
                        td.className = 'cell-invalid';
                    }
                    tr.appendChild(td);
                });
                
                const tdName = document.createElement('td');
                tdName.innerText = row.name;
                tdName.className = 'font-bold';
                tr.appendChild(tdName);
                
                previewTableBody.appendChild(tr);
            });
        } catch(e) {
            fileInfo.innerHTML = `<span class="text-red">VALIDATION ERROR: ${e.message}</span>`;
            previewPanel.style.display = 'none';
        }
    }
    
    cancelBtn.addEventListener('click', () => {
        uploadedFile = null;
        fileInput.value = '';
        fileInfo.innerText = '';
        previewPanel.style.display = 'none';
    });
    
    executeBtn.addEventListener('click', async () => {
        if (!uploadedFile) return;
        
        executeBtn.disabled = true;
        executeBtn.innerHTML = `<i class="fa-solid fa-gear fa-spin"></i> Processing & Correlating AI...`;
        
        const formData = new FormData();
        formData.append('file', uploadedFile);
        
        try {
            const response = await fetch('/api/import?preview=false', {
                method: 'POST',
                body: formData
            });
            const res = await response.json();
            
            if (res.error) throw new Error(res.error);
            
            showToast("Import Complete", res.message, "high");
            
            uploadedFile = null;
            fileInput.value = '';
            fileInfo.innerText = '';
            previewPanel.style.display = 'none';
            
            const filterSelect = document.getElementById('soc-source-filter');
            if (filterSelect) {
                filterSelect.value = 'imported';
                sessionStorage.setItem('soc_source', 'imported');
            }
            
            loadDashboardStats();
            loadNotifications();
        } catch(e) {
            showToast("Import Failed", e.message, "high");
        } finally {
            executeBtn.disabled = false;
            executeBtn.innerHTML = `<i class="fa-solid fa-circle-check"></i> Import & Run AI Analysis`;
        }
    });
}
