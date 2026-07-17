// NexusShield XDR - Explainable AI Drawer & Behavioral Fingerprints

// 1. AI Explainable Drawer Logic
const drawer = document.getElementById('ai-drawer');
const closeDrawerBtn = document.getElementById('close-drawer-btn');
const drawerContent = document.getElementById('drawer-content-pane');

if (closeDrawerBtn) {
    closeDrawerBtn.addEventListener('click', () => {
        drawer.classList.remove('open');
    });
}

// Function to slide open drawer and load threat alert details
async function openAIEngineDrawer(alertId) {
    try {
        const response = await fetch('/api/alerts?source=combined');
        const alerts = await response.json();
        const alert = alerts.find(a => a.id == alertId);
        
        if (!alert) {
            console.error("Alert not found in current feed:", alertId);
            return;
        }

        // Open drawer UI
        drawer.classList.add('open');
        drawerContent.innerHTML = `<div class="text-center font-mono py-4"><i class="fa-solid fa-spinner fa-spin text-cyan"></i> Correlating indicators...</div>`;

        // Load timeline steps
        const timelineRes = await fetch(`/api/alerts/${alertId}/timeline`);
        const timelineSteps = await timelineRes.json();

        renderAlertDrawer(alert, timelineSteps);
    } catch(e) {
        drawerContent.innerHTML = `<div class="text-red">Error parsing AI explainability: ${e.message}</div>`;
    }
}

// Function to open drawer and load quantum alerts
async function openQuantumDrawer(quantumAlertId) {
    try {
        const response = await fetch('/api/quantum/alerts?source=combined');
        const alerts = await response.json();
        const alert = alerts.find(a => a.id == quantumAlertId);
        
        if (!alert) {
            console.error("Quantum alert not found:", quantumAlertId);
            return;
        }

        drawer.classList.add('open');
        drawerContent.innerHTML = `<div class="text-center font-mono py-4"><i class="fa-solid fa-spinner fa-spin text-cyan"></i> Loading quantum timeline...</div>`;

        const timelineRes = await fetch(`/api/quantum/${quantumAlertId}/timeline`);
        const timelineSteps = await timelineRes.json();

        renderQuantumDrawer(alert, timelineSteps);
    } catch (e) {
        drawerContent.innerHTML = `<div class="text-red">Error parsing Quantum timeline: ${e.message}</div>`;
    }
}

function renderAlertDrawer(alert, timelineSteps) {
    // Select risk color theme
    let riskColor = 'emerald';
    if (alert.risk_score > 70) riskColor = 'red';
    else if (alert.risk_score > 30) riskColor = 'orange';

    const reasonListItems = alert.explainable_ai.map(r => `<li><i class="fa-solid fa-triangle-exclamation"></i> ${r}</li>`).join('');

    const timelineNodes = timelineSteps.map(step => `
        <div class="timeline-node ${alert.risk_score > 70 ? 'danger' : ''}">
            <div class="timeline-time">${step.event_time}</div>
            <div class="timeline-desc">${step.event_description}</div>
        </div>
    `).join('');

    drawerContent.innerHTML = `
        <div class="ai-risk-panel">
            <!-- Metric Radial Gauge -->
            <div class="ai-risk-gauge-container">
                <div class="gauge-canvas-wrapper">
                    <svg class="gauge-svg" width="100" height="100" viewBox="0 0 100 100">
                        <circle class="gauge-bg" cx="50" cy="50" r="40"></circle>
                        <circle class="gauge-fill ${riskColor}" id="drawer-gauge-fill" cx="50" cy="50" r="40" 
                                style="stroke-dashoffset: 251.2;"></circle>
                    </svg>
                    <div class="gauge-text ${riskColor}">${alert.risk_score}%</div>
                </div>
                <div class="ai-meta-rows">
                    <div class="meta-item">
                        <span class="text-muted">Behavior Confidence:</span>
                        <span class="font-mono text-cyan">${alert.confidence_score}%</span>
                    </div>
                    <div class="progress-bar-container">
                        <div class="progress-bar-fill cyan" style="width: ${alert.confidence_score}%"></div>
                    </div>
                    <div class="meta-item" style="margin-top: 5px;">
                        <span class="text-muted">Profile Similarity:</span>
                        <span class="font-mono text-emerald">${alert.similarity_score}%</span>
                    </div>
                    <div class="progress-bar-container">
                        <div class="progress-bar-fill emerald" style="width: ${alert.similarity_score}%"></div>
                    </div>
                    <div class="meta-item" style="margin-top: 5px;">
                        <span class="text-muted">Drift Index:</span>
                        <span class="font-mono text-orange">${alert.drift_score}%</span>
                    </div>
                    <div class="progress-bar-container">
                        <div class="progress-bar-fill orange" style="width: ${alert.drift_score}%"></div>
                    </div>
                </div>
            </div>

            <!-- Intelligent Decision Block -->
            <div class="decision-card ${alert.risk_score > 70 ? 'high-risk' : ''}">
                <h4><i class="fa-solid fa-robot"></i> Automated Decision Recommendation</h4>
                <div class="decision-action">${alert.action_taken}</div>
            </div>

            <!-- Explainable AI Panel (Reasons Tree) -->
            <div class="ai-reason-card">
                <h4><i class="fa-solid fa-tree-deciduous"></i> Behavior Anomaly Correlation Reasons</h4>
                <ul class="reason-tree">
                    ${reasonListItems}
                </ul>
            </div>

            <!-- Threat Timeline Block -->
            <div class="timeline-card">
                <h4><i class="fa-solid fa-timeline"></i> Correlated Threat Timeline</h4>
                <div class="timeline-flow">
                    ${timelineNodes}
                </div>
            </div>
            
            <!-- Metadata logs -->
            <div class="ai-reason-card" style="font-size: 0.75rem;">
                <h4 style="margin-bottom: 0.5rem;"><i class="fa-solid fa-circle-nodes"></i> Cybersecurity Telemetry Details</h4>
                <div style="display: flex; flex-direction: column; gap: 0.35rem;">
                    <div><strong>Access IP:</strong> <span class="font-mono">${alert.ip_address || 'N/A'}</span></div>
                    <div><strong>Device Hash:</strong> <span class="text-muted">${alert.device || 'N/A'} (${alert.browser || 'N/A'})</span></div>
                    <div><strong>Session Network:</strong> <span class="font-mono text-cyan">${alert.network_type || 'N/A'}</span></div>
                    ${alert.transaction_amount ? `
                        <div style="border-top: 1px solid rgba(255,255,255,0.05); margin-top: 0.5rem; padding-top: 0.5rem;">
                            <strong>Transaction Ledger Link:</strong> <span class="font-mono text-orange">${alert.transaction_id}</span>
                        </div>
                        <div><strong>Amount:</strong> <span class="font-mono font-bold text-red">$${alert.transaction_amount.toFixed(2)}</span></div>
                        <div><strong>Receiver:</strong> <span class="font-bold">${alert.transaction_receiver}</span></div>
                        <div><strong>Payment Method:</strong> <span>${alert.payment_method}</span></div>
                    ` : ''}
                </div>
            </div>
        </div>
    `;

    // Trigger stroke-dashoffset transition
    setTimeout(() => {
        const fill = document.getElementById('drawer-gauge-fill');
        if (fill) {
            const circumference = 2 * Math.PI * 40; // 251.2
            const offset = circumference - (alert.risk_score / 100) * circumference;
            fill.style.strokeDashoffset = offset;
        }
    }, 100);
}

function renderQuantumDrawer(alert, timelineSteps) {
    let riskColor = 'orange';
    if (alert.risk_level === 'Critical' || alert.risk_level === 'High') riskColor = 'red';
    else if (alert.risk_level === 'Low') riskColor = 'cyan';
    
    let stateColor = 'red';
    if (alert.readiness_status === 'Mitigated') stateColor = 'emerald';
    else if (alert.readiness_status === 'Under Review') stateColor = 'orange';

    const timelineNodes = timelineSteps.map(step => `
        <div class="timeline-node ${riskColor === 'red' ? 'danger' : ''}">
            <div class="timeline-time">${step.event_time}</div>
            <div class="timeline-desc">${step.event_description}</div>
        </div>
    `).join('');

    drawerContent.innerHTML = `
        <div class="ai-risk-panel">
            <div class="decision-card ${riskColor === 'red' ? 'high-risk' : ''}">
                <h4><i class="fa-solid fa-radiation"></i> Cryptographic Threat Indicator</h4>
                <div class="decision-action text-red font-mono" style="font-size: 1rem; margin-top: 0.2rem;">
                    ${alert.indicator}
                </div>
                <div style="font-size: 0.75rem; color: var(--text-secondary); margin-top: 0.5rem; line-height: 1.4;">
                    ${alert.details}
                </div>
            </div>

            <!-- Readiness and posture stats -->
            <div class="ai-reason-card">
                <h4><i class="fa-solid fa-shield-halved"></i> Quantum Vulnerability Report</h4>
                <div class="info-rows">
                    <div class="info-row">
                        <span>Risk Threat Severity:</span>
                        <span class="text-${riskColor} font-bold font-mono">${alert.risk_level}</span>
                    </div>
                    <div class="info-row">
                        <span>Readiness Posture:</span>
                        <span class="text-${stateColor} font-bold font-mono">${alert.readiness_status}</span>
                    </div>
                    <div class="info-row">
                        <span>Monitored Event Time:</span>
                        <span class="text-muted font-mono">${new Date(alert.event_time).toLocaleString()}</span>
                    </div>
                </div>
            </div>

            <!-- Mitigation Recommendation -->
            <div class="pqc-recommendation-card" style="background-color: var(--orange-dim); border-color: rgba(249, 115, 22, 0.3);">
                <h3 class="text-orange" style="font-weight: 700; margin-bottom: 0.4rem; font-size: 0.85rem;">
                    <i class="fa-solid fa-microchip"></i> Required Post-Quantum Remediation
                </h3>
                <p style="font-size: 0.75rem; line-height: 1.4; color: var(--text-primary);">
                    ${alert.recommendation}
                </p>
            </div>

            <!-- Quantum Timeline -->
            <div class="timeline-card">
                <h4><i class="fa-solid fa-timeline"></i> Sensor Correlation Timeline</h4>
                <div class="timeline-flow">
                    ${timelineNodes}
                </div>
            </div>
        </div>
    `;
}

// 2. AI Behaviour Intelligence Engine Tab Logic
function initAIEngineTab() {
    loadCustomerSelection();
    
    const select = document.getElementById('ai-customer-select');
    if (select) {
        select.addEventListener('change', (e) => {
            const customerId = e.target.value;
            if (customerId) {
                loadCustomerBehaviorProfile(customerId);
            } else {
                renderAIEmptyState();
            }
        });
    }
}

async function loadCustomerSelection() {
    try {
        const response = await fetch(getUrlWithSource('/api/customers'));
        const list = await response.json();
        
        const select = document.getElementById('ai-customer-select');
        if (!select) return;
        
        select.innerHTML = '<option value="">-- Choose Monitored Customer --</option>';
        list.forEach(c => {
            const opt = document.createElement('option');
            opt.value = c.id;
            opt.innerText = `${c.name} (${c.normal_login_location})`;
            select.appendChild(opt);
        });
    } catch(e) {
        console.error("Failed to load customer list for selector:", e);
    }
}

async function loadCustomerBehaviorProfile(customerId) {
    const pane = document.getElementById('ai-diagnostics-pane');
    const profilePane = document.getElementById('profile-details-pane');
    
    pane.innerHTML = `<div class="text-center font-mono py-8"><i class="fa-solid fa-spinner fa-spin text-cyan"></i> Loading behavioral parameters...</div>`;
    
    try {
        // Fetch customer profile details
        const response = await fetch(getUrlWithSource('/api/customers'));
        const list = await response.json();
        const c = list.find(cust => cust.id == customerId);
        
        if (!c) throw new Error("Profile not found.");
        
        // Expose Profile sidebar info
        profilePane.innerHTML = `
            <div class="profile-title">${c.name}</div>
            <div class="profile-email">${c.email}</div>
            <div class="info-rows">
                <div class="info-row">
                    <span>Base Locale:</span>
                    <span>${c.normal_login_location}</span>
                </div>
                <div class="info-row">
                    <span>Baseline Device:</span>
                    <span>${c.preferred_device}</span>
                </div>
                <div class="info-row">
                    <span>Baseline Browser:</span>
                    <span>${c.preferred_browser}</span>
                </div>
                <div class="info-row">
                    <span>Txn Monthly Freq:</span>
                    <span class="font-mono text-cyan">${c.transaction_frequency} txns/mo</span>
                </div>
                <div class="info-row">
                    <span>Average Txn Amount:</span>
                    <span class="font-mono text-emerald">$${c.avg_transaction_amount.toFixed(2)}</span>
                </div>
            </div>
        `;
        
        // Fetch recent threat alert logs to check similarity/drift metrics
        const alertsResponse = await fetch(getUrlWithSource('/api/alerts'));
        const alerts = await alertsResponse.json();
        const recentAlert = alerts.find(a => a.customer_id == customerId);
        
        let simScore = 98;
        let driftScore = 2;
        let confScore = 95;
        let riskScore = 8;
        let subTitleText = "Normal User Activity matches baseline footprint parameters.";
        let statusBadge = `<span class="badge badge-emerald font-mono">NORMAL BEHAVIOR</span>`;
        let reasonsHtml = `<li><i class="fa-solid fa-circle-check text-emerald"></i> Login coordinates match normal location</li>
                           <li><i class="fa-solid fa-circle-check text-emerald"></i> Device browser and operating system signatures match</li>
                           <li><i class="fa-solid fa-circle-check text-emerald"></i> Transactions adhere to historical average spending limits</li>`;
        let actionRecommendation = "Allow Transaction";
        let riskColor = "emerald";

        if (recentAlert) {
            simScore = recentAlert.similarity_score;
            driftScore = recentAlert.drift_score;
            confScore = recentAlert.confidence_score;
            riskScore = recentAlert.risk_score;
            riskColor = riskScore > 70 ? 'red' : (riskScore > 30 ? 'orange' : 'emerald');
            statusBadge = `<span class="badge badge-${riskColor} font-mono">${recentAlert.threat_pattern.toUpperCase()}</span>`;
            subTitleText = `Engine flagged anomaly: ${recentAlert.threat_pattern}`;
            reasonsHtml = recentAlert.explainable_ai.map(r => `<li><i class="fa-solid fa-circle-xmark text-red"></i> ${r}</li>`).join('');
            actionRecommendation = recentAlert.action_taken;
        }

        pane.innerHTML = `
            <div class="card-header">
                <h2><i class="fa-solid fa-fingerprint text-${riskColor}"></i> Behavior Diagnostics Grid</h2>
                ${statusBadge}
            </div>
            <p class="card-desc">${subTitleText}</p>
            
            <!-- Metrics breakdown -->
            <div class="biometrics-grid">
                <div class="bio-card">
                    <div class="bio-num text-emerald">${simScore}%</div>
                    <div class="bio-label">Similarity Index</div>
                </div>
                <div class="bio-card">
                    <div class="bio-num text-orange">${driftScore}%</div>
                    <div class="bio-label">Behavior Drift</div>
                </div>
                <div class="bio-card">
                    <div class="bio-num text-cyan">${confScore}%</div>
                    <div class="bio-label">Confidence Score</div>
                </div>
            </div>

            <!-- Explainable Reasons -->
            <div class="ai-reason-card" style="margin-bottom: 1.5rem;">
                <h4><i class="fa-solid fa-route"></i> Behavioral Parameters Correlation Check</h4>
                <ul class="reason-tree" style="margin-top: 0.5rem;">
                    ${reasonsHtml}
                </ul>
            </div>

            <!-- Intelligent Recommendations block -->
            <div class="decision-card ${riskScore > 70 ? 'high-risk' : ''}">
                <h4 style="font-size: 0.8rem; margin-bottom: 0.2rem;"><i class="fa-solid fa-robot"></i> Recommendation Output</h4>
                <div class="decision-action" style="font-size: 1.05rem;">${actionRecommendation}</div>
            </div>
        `;
    } catch(e) {
        pane.innerHTML = `<div class="text-red">Failed to load diagnostics: ${e.message}</div>`;
    }
}

function renderAIEmptyState() {
    const pane = document.getElementById('ai-diagnostics-pane');
    const profilePane = document.getElementById('profile-details-pane');
    
    profilePane.innerHTML = `<p class="text-muted">Select a customer profile to display their baseline normal behavior models, calculated similarity percentages, and feature drift indexes.</p>`;
    pane.innerHTML = `
        <div class="card-header">
            <h2><i class="fa-solid fa-dna text-emerald"></i> AI Behavioral Fingerprint</h2>
            <span class="badge badge-emerald font-mono">STABLE BASELINE</span>
        </div>
        <div class="ai-empty-state">
            <i class="fa-solid fa-brain-circuit empty-icon"></i>
            <h3>No Customer Selected</h3>
            <p>Choose a customer from the dropdown to check their correlated telemetry-transaction historical model.</p>
        </div>
    `;
}

// Export functions to global scope
window.openAIEngineDrawer = openAIEngineDrawer;
window.openQuantumDrawer = openQuantumDrawer;
window.initAIEngineTab = initAIEngineTab;
