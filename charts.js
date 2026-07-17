// Chart.js Configuration for SOC Analytics Center

const chartInstances = {};

// Default styling variables for Chart.js
const chartColors = {
    cyan: '#00f0ff',
    cyanDim: 'rgba(0, 240, 255, 0.15)',
    emerald: '#10b981',
    emeraldDim: 'rgba(16, 185, 129, 0.15)',
    orange: '#f97316',
    orangeDim: 'rgba(249, 115, 22, 0.15)',
    red: '#ef4444',
    redDim: 'rgba(239, 68, 68, 0.15)',
    gridColor: 'rgba(255, 255, 255, 0.05)',
    textColor: '#9ca3af'
};

async function renderAnalyticsCharts() {
    try {
        const response = await fetch(getUrlWithSource('/api/analytics'));
        const data = await response.json();
        if (data.error) throw new Error(data.error);

        // Common configurations
        Chart.defaults.color = chartColors.textColor;
        Chart.defaults.font.family = "'Inter', sans-serif";
        
        const gridConfig = {
            color: chartColors.gridColor,
            drawTicks: false
        };

        // 1. Daily Transactions (Line Chart)
        const dailyTxnsCtx = document.getElementById('chart-daily-txns');
        if (dailyTxnsCtx) {
            destroyChart('daily-txns');
            chartInstances['daily-txns'] = new Chart(dailyTxnsCtx, {
                type: 'line',
                data: {
                    labels: data.daily_labels,
                    datasets: [{
                        label: 'Transaction Volume ($)',
                        data: data.daily_transactions.map(d => d.amount),
                        borderColor: chartColors.cyan,
                        backgroundColor: chartColors.cyanDim,
                        borderWidth: 2,
                        fill: true,
                        tension: 0.3
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: gridConfig },
                        y: { 
                            grid: gridConfig,
                            ticks: { callback: (value) => '$' + formatCompact(value) }
                        }
                    }
                }
            });
        }

        // 2. Threat Categories (Horizontal Bar Chart)
        const threatCatsCtx = document.getElementById('chart-threat-cats');
        if (threatCatsCtx) {
            destroyChart('threat-cats');
            
            const cats = Object.keys(data.threat_categories);
            const counts = Object.values(data.threat_categories);

            chartInstances['threat-cats'] = new Chart(threatCatsCtx, {
                type: 'bar',
                data: {
                    labels: cats.length > 0 ? cats : ["Brute Force", "Impossible Travel", "Card Fraud"],
                    datasets: [{
                        label: 'Incidents Flagged',
                        data: counts.length > 0 ? counts : [0, 0, 0],
                        backgroundColor: [
                            chartColors.red, chartColors.orange, chartColors.red, 
                            chartColors.cyan, chartColors.orange, chartColors.cyan
                        ],
                        borderRadius: 6
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: gridConfig, ticks: { precision: 0 } },
                        y: { grid: { display: false } }
                    }
                }
            });
        }

        // 3. Device Usage (Doughnut Chart)
        const devicesCtx = document.getElementById('chart-devices');
        if (devicesCtx) {
            destroyChart('devices');
            
            const devs = Object.keys(data.device_usage);
            const devCounts = Object.values(data.device_usage);

            chartInstances['devices'] = new Chart(devicesCtx, {
                type: 'doughnut',
                data: {
                    labels: devs.length > 0 ? devs : ["iPhone", "Dell", "MacBook"],
                    datasets: [{
                        data: devCounts.length > 0 ? devCounts : [1, 1, 1],
                        backgroundColor: [
                            '#00f0ff', '#10b981', '#f97316', '#a855f7', '#3b82f6'
                        ],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'right', labels: { boxWidth: 10 } }
                    },
                    cutout: '65%'
                }
            });
        }

        // 4. Core Login Locations (Vertical Bar Chart)
        const locationsCtx = document.getElementById('chart-locations');
        if (locationsCtx) {
            destroyChart('locations');
            
            const locs = Object.keys(data.login_locations);
            const locCounts = Object.values(data.login_locations);

            chartInstances['locations'] = new Chart(locationsCtx, {
                type: 'bar',
                data: {
                    labels: locs.map(l => l.split(',')[0]),
                    datasets: [{
                        label: 'Active Sessions',
                        data: locCounts,
                        backgroundColor: chartColors.cyanDim,
                        borderColor: chartColors.cyan,
                        borderWidth: 1,
                        borderRadius: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: { display: false } },
                        y: { grid: gridConfig, ticks: { precision: 0 } }
                    }
                }
            });
        }

        // 5. Mitigation Performance (Stacked Line Chart)
        const mitigatedCtx = document.getElementById('chart-mitigated');
        if (mitigatedCtx) {
            destroyChart('mitigated');
            
            chartInstances['mitigated'] = new Chart(mitigatedCtx, {
                type: 'line',
                data: {
                    labels: data.monthly_stats.labels,
                    datasets: [
                        {
                            label: 'Mitigated Fraud Attempts',
                            data: data.monthly_stats.mitigated_threats,
                            borderColor: chartColors.emerald,
                            backgroundColor: 'transparent',
                            borderWidth: 2,
                            tension: 0.2
                        },
                        {
                            label: 'Quantum Alerts Checked',
                            data: data.monthly_stats.quantum_anomalies,
                            borderColor: chartColors.orange,
                            backgroundColor: 'transparent',
                            borderWidth: 2,
                            tension: 0.2
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { position: 'top', labels: { boxWidth: 10 } } },
                    scales: {
                        x: { grid: gridConfig },
                        y: { grid: gridConfig, ticks: { precision: 0 } }
                    }
                }
            });
        }

        // 6. Browser Fingerprints (Pie Chart)
        const browsersCtx = document.getElementById('chart-browsers');
        if (browsersCtx) {
            destroyChart('browsers');
            
            const browsers = Object.keys(data.browser_usage);
            const browserCounts = Object.values(data.browser_usage);

            chartInstances['browsers'] = new Chart(browsersCtx, {
                type: 'pie',
                data: {
                    labels: browsers,
                    datasets: [{
                        data: browserCounts,
                        backgroundColor: [
                            'rgba(0, 240, 255, 0.7)',
                            'rgba(16, 185, 129, 0.7)',
                            'rgba(249, 115, 22, 0.7)',
                            'rgba(239, 68, 68, 0.7)'
                        ],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'right', labels: { boxWidth: 10 } }
                    }
                }
            });
        }

    } catch(e) {
        console.error("Failed to render Chart.js graphics:", e);
    }
}

function destroyChart(id) {
    if (chartInstances[id]) {
        chartInstances[id].destroy();
        delete chartInstances[id];
    }
}

// Compact numbers formatting helper
function formatCompact(number) {
    if (number >= 1.0e+6) return (number / 1.0e+6).toFixed(1) + "M";
    if (number >= 1.0e+3) return (number / 1.0e+3).toFixed(1) + "k";
    return number.toFixed(0);
}

// Export to window global scope
window.renderAnalyticsCharts = renderAnalyticsCharts;
