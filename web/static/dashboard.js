/**
 * VellumIR Dashboard JS
 * Handles Chart.js initialization, SSE progress tracking, 
 * and dynamic data updates.
 */

const charts = {};
const chartFilters = {}; // Store individual chart filter states

// --- Chart Initialization ---

function initCharts(caseId, prefetchedData) {
    console.log('initCharts called with caseId:', caseId, 'prefetchedData:', prefetchedData);
    if (!caseId) return;

    // Initialize default filter states
    chartFilters.timeline = localStorage.getItem('filter_timeline') || '1h';
    chartFilters.topIps = localStorage.getItem('filter_topIps') || '24h';
    chartFilters.severity = localStorage.getItem('filter_severity') || '24h';
    chartFilters.source = localStorage.getItem('filter_source') || '24h';
    chartFilters.iocs = localStorage.getItem('filter_iocs') || '24h';
    chartFilters.topUsers = localStorage.getItem('filter_topUsers') || '24h';
    chartFilters.topSystems = localStorage.getItem('filter_topSystems') || '24h';
    chartFilters.loginRatio = localStorage.getItem('filter_loginRatio') || '24h';
    chartFilters.mitreTech = localStorage.getItem('filter_mitreTech') || '24h';
    chartFilters.geoHeatmap = localStorage.getItem('filter_geoHeatmap') || '24h';
    chartFilters.topCommands = localStorage.getItem('filter_topCommands') || '24h';

    function renderMainData(data) {
        console.log('renderMainData called with:', data);
        window.dashboardData = data;
        // Update counters first — before any chart that could throw
        updateStatsCounters(data.stats);
        const stagesEl = document.getElementById('totalStagesCount');
        if (stagesEl) stagesEl.innerText = data.sessions.reduce((acc, s) => acc + (s.stages ? s.stages.length : 0), 0);
        // Render each chart independently so one failure doesn't block others
        try { renderTopIps(data.stats.top_ips, chartFilters.topIps); } catch(e) { console.error('renderTopIps:', e); }
        try { renderSeverityPie(data.stats.severity, chartFilters.severity); } catch(e) { console.error('renderSeverityPie:', e); }
        try { renderSourceDist(data.stats.sources, chartFilters.source); } catch(e) { console.error('renderSourceDist:', e); }
        try { updateAlertsTable(data.alerts); } catch(e) { console.error('updateAlertsTable:', e); }
        try { updateAttackChain(data.sessions); } catch(e) { console.error('updateAttackChain:', e); }
        try { updateIocList(data.iocs, chartFilters.iocs); } catch(e) { console.error('updateIocList:', e); }
        // Timeline is async, render separately
        try { renderTimeline(caseId); } catch(e) { console.error('renderTimeline:', e); }
    }

    if (prefetchedData) {
        console.log('Using prefetchedData');
        renderMainData(prefetchedData);
    } else {
        console.log('Fetching dashboard data');
        fetch(`/api/dashboard/${caseId}?time_range=all`)
            .then(res => res.json())
            .then(renderMainData)
            .catch(err => console.error('Error fetching dashboard data:', err));
    }

    // Load extended metrics
    fetch(`/api/dashboard/${caseId}/extended?time_range=all`)
        .then(res => res.json())
        .then(data => {
            console.log('Extended metrics loaded:', data);
            window.extendedData = data;
            try { renderTopUsers(data.top_users, chartFilters.topUsers); } catch(e) { console.error('renderTopUsers:', e); }
            try { renderTopSystems(data.top_hostnames, chartFilters.topSystems); } catch(e) { console.error('renderTopSystems:', e); }
            try { renderLoginRatio(data.login_ratio, chartFilters.loginRatio); } catch(e) { console.error('renderLoginRatio:', e); }
            try { renderMitreTechniques(data.mitre_techniques, chartFilters.mitreTech); } catch(e) { console.error('renderMitreTechniques:', e); }
            try { renderGeoHeatmap(data.geo_heatmap, chartFilters.geoHeatmap); } catch(e) { console.error('renderGeoHeatmap:', e); }
            try { renderTopCommands(data.top_commands, chartFilters.topCommands); } catch(e) { console.error('renderTopCommands:', e); }
        })
        .catch(err => console.error('Error fetching extended metrics:', err));

    // Setup filter listeners
    setupFilterListeners(caseId);
}

function renderTimeline(caseId) {
    const granularity = chartFilters.timeline;
    
    fetch(`/api/dashboard/${caseId}/timeline?granularity=${granularity}&time_range=all`)
        .then(res => res.json())
        .then(timelineData => {
            const ctx = document.getElementById('timelineChart').getContext('2d');
            const labels = timelineData.map(d => d.bucket);
            const counts = timelineData.map(d => d.count);

            if (charts.timeline) charts.timeline.destroy();

            const granularityLabel = {
                '15m': '15 Minutes',
                '30m': '30 Minutes',
                '1h': 'Hour',
                '6h': '6 Hours',
                '12h': '12 Hours'
            }[granularity] || 'Hour';

            charts.timeline = new Chart(ctx, {
                type: 'line',
                data: {
                    labels: labels,
                    datasets: [{
                        label: `Events per ${granularityLabel}`,
                        data: counts,
                        borderColor: '#00d2ff',
                        backgroundColor: 'rgba(0, 210, 255, 0.1)',
                        fill: true,
                        tension: 0.4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                        x: { grid: { display: false } }
                    }
                }
            });
        });
}

function renderTopIps(ipData, timeFilter = '24h') {
    const ctx = document.getElementById('topIpsChart').getContext('2d');
    const labels = ipData.map(d => d.src_ip);
    const counts = ipData.map(d => d.count);

    if (charts.topIps) charts.topIps.destroy();

    charts.topIps = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Event Count',
                data: counts,
                backgroundColor: '#3a7bd5'
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { grid: { display: false } }
            }
        }
    });
}

function renderSeverityPie(severityData, timeFilter = '24h') {
    const ctx = document.getElementById('severityChart').getContext('2d');
    const labels = severityData.map(d => d.severity);
    const counts = severityData.map(d => d.count);

    const colors = {
        'CRITICAL': '#d50000',
        'HIGH': '#ff5252',
        'MEDIUM': '#ffd600',
        'LOW': '#2196f3',
        'INFO': '#666'
    };

    if (charts.severity) charts.severity.destroy();

    charts.severity = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: counts,
                backgroundColor: labels.map(l => colors[l] || '#888'),
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right' }
            }
        }
    });
}

function renderSourceDist(sourceData, timeFilter = '24h') {
    const ctx = document.getElementById('sourceChart').getContext('2d');
    const labels = sourceData.map(d => d.log_format);
    const counts = sourceData.map(d => d.count);

    if (charts.source) charts.source.destroy();

    charts.source = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Event Count',
                data: counts,
                backgroundColor: ['#00d2ff', '#3a7bd5', '#9c27b0', '#00e676', '#ff5722', '#795548', '#607d8b']
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                x: { grid: { display: false } }
            }
        }
    });
}

// --- Data Updaters ---

function updateAlertsTable(alerts) {
    const tbody = document.getElementById('alertsTableBody');
    if (!tbody) return;
    tbody.innerHTML = '';

    alerts.slice().reverse().forEach(alert => {
        const row = document.createElement('tr');
        const sevClass = `badge-${alert.severity.toLowerCase()}`;
        row.innerHTML = `
            <td>${new Date(alert.timestamp).toLocaleString()}</td>
            <td><span class="badge ${sevClass}">${alert.severity}</span></td>
            <td>${alert.rule_name}</td>
            <td>${alert.mitre_technique || 'N/A'}</td>
            <td>${alert.src_ip || '-'}</td>
            <td>${alert.description}</td>
        `;
        tbody.appendChild(row);
    });
}

function updateAttackChain(sessions) {
    const container = document.getElementById('attackChainView');
    if (!container) return;
    container.innerHTML = '';

    const chainSessions = sessions.filter(s => s.stages.length > 0);

    if (chainSessions.length === 0) {
        container.innerHTML = '<div style="text-align:center; padding: 2rem; opacity: 0.5;">No significant attack chains detected.</div>';
        return;
    }

    chainSessions.forEach(session => {
        const item = document.createElement('div');
        item.className = 'glass';
        item.style.padding = '1rem';
        item.style.marginBottom = '1rem';
        
        const stagesHtml = session.stages.map(s => `<span class="badge" style="background: rgba(255,255,255,0.1); margin-right: 5px;">${s}</span>`).join(' → ');
        
        item.innerHTML = `
            <div style="display:flex; justify-content:space-between; margin-bottom: 0.5rem;">
                <strong>${session.src_ip}</strong>
                <span class="badge badge-${session.overall_severity.toLowerCase()}">${session.overall_severity}</span>
            </div>
            <div style="font-size: 0.85rem; margin-bottom: 0.5rem; opacity: 0.7;">
                ${stagesHtml}
            </div>
            <div style="font-size: 0.75rem; opacity: 0.6;">
                Duration: ${new Date(session.start_time).toLocaleTimeString()} - ${new Date(session.end_time).toLocaleTimeString()} | ${session.event_count} events
            </div>
        `;
        container.appendChild(item);
    });
}

function updateIocList(iocs, timeFilter = '24h') {
    const container = document.getElementById('iocListView');
    if (!container) return;
    container.innerHTML = '';

    if (iocs.length === 0) {
        container.innerHTML = '<div style="text-align:center; padding: 2rem; opacity: 0.5;">No critical IOCs found.</div>';
        return;
    }

    iocs.forEach(ioc => {
        const item = document.createElement('div');
        item.style.display = 'flex';
        item.style.justifyContent = 'space-between';
        item.style.padding = '0.5rem';
        item.style.borderBottom = '1px solid rgba(255,255,255,0.05)';
        
        const sevColor = ioc.severity === 'CRITICAL' ? '#d50000' : (ioc.severity === 'HIGH' ? '#ff5252' : '#ffd600');
        
        item.innerHTML = `
            <div>
                <span style="color: ${sevColor}; font-weight: bold; margin-right: 10px;">•</span>
                <span style="font-family: monospace;">${ioc.value}</span>
            </div>
            <div style="font-size: 0.75rem; opacity: 0.6; text-align: right;">
                ${ioc.ioc_type}
            </div>
        `;
        container.appendChild(item);
    });
}

function updateStatsCounters(stats) {
    console.log('updateStatsCounters called with:', stats);
    const eventsEl = document.getElementById('totalEventsCount');
    const alertsEl = document.getElementById('totalAlertsCount');
    if (eventsEl) {
        eventsEl.innerText = stats.total_events.toLocaleString();
        console.log('Updated totalEventsCount to:', stats.total_events);
    }
    if (alertsEl) {
        alertsEl.innerText = stats.total_alerts.toLocaleString();
        console.log('Updated totalAlertsCount to:', stats.total_alerts);
    }
}

// --- SSE Progress Stream ---

function startProgressStream(jobId, caseId) {
    const progressFill = document.getElementById('progressBarFill');
    const statusText = document.getElementById('progressStatusText');
    const progressStats = document.getElementById('progressStats');
    const eventSource = new EventSource(`/api/progress/${jobId}`);

    eventSource.onmessage = function(event) {
        const data = JSON.parse(event.data);
        
        if (data.status === 'not_found' || data.status === 'failed') {
            eventSource.close();
            statusText.innerText = data.message || 'Processing failed.';
            statusText.style.color = '#ff5252';
            return;
        }

        progressFill.style.width = data.progress + '%';
        statusText.innerText = data.message;
        
        if (progressStats) {
            progressStats.innerHTML = `
                Files: ${data.files_processed}/${data.files_total} | 
                Events: ${data.events_found} | 
                Alerts: ${data.rules_fired}
            `;
        }

        if (data.status === 'completed') {
            eventSource.close();
            statusText.innerText = 'Processing complete! Refreshing dashboard...';
            setTimeout(() => {
                // Force cache-busting reload
                window.location.href = window.location.pathname + '?t=' + Date.now();
            }, 1500);
        }
    };

    eventSource.onerror = function() {
        eventSource.close();
        statusText.innerText = 'Connection to server lost.';
    };
}


// --- New Chart Renderers ---

function renderTopUsers(userData, timeFilter = '24h') {
    const canvas = document.getElementById('topUsersChart');
    if (!canvas) return;
    
    if (!userData || userData.length === 0) {
        // Clear chart and show message
        if (charts.topUsers) {
            charts.topUsers.destroy();
            charts.topUsers = null;
        }
        canvas.style.display = 'none';
        let msg = canvas.parentElement.querySelector('.no-data-msg');
        if (!msg) {
            msg = document.createElement('div');
            msg.className = 'no-data-msg';
            msg.style.cssText = 'display: flex; align-items: center; justify-content: center; height: 280px; opacity: 0.5;';
            msg.textContent = 'No user data available in logs';
            canvas.parentElement.appendChild(msg);
        }
        msg.style.display = 'flex';
        return;
    }
    
    // Hide message and show canvas
    canvas.style.display = 'block';
    const msg = canvas.parentElement.querySelector('.no-data-msg');
    if (msg) msg.style.display = 'none';
    
    const labels = userData.map(d => d.user);
    const counts = userData.map(d => d.count);

    if (charts.topUsers) charts.topUsers.destroy();

    charts.topUsers = new Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Events',
                data: counts,
                backgroundColor: '#9c27b0'
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { grid: { display: false } }
            }
        }
    });
}

function renderTopSystems(hostnameData, timeFilter = '24h') {
    const canvas = document.getElementById('topSystemsChart');
    if (!canvas) return;
    
    if (!hostnameData || hostnameData.length === 0) {
        // Clear chart and show message
        if (charts.topSystems) {
            charts.topSystems.destroy();
            charts.topSystems = null;
        }
        canvas.style.display = 'none';
        let msg = canvas.parentElement.querySelector('.no-data-msg');
        if (!msg) {
            msg = document.createElement('div');
            msg.className = 'no-data-msg';
            msg.style.cssText = 'display: flex; align-items: center; justify-content: center; height: 280px; opacity: 0.5;';
            msg.textContent = 'No hostname data available in logs';
            canvas.parentElement.appendChild(msg);
        }
        msg.style.display = 'flex';
        return;
    }
    
    // Hide message and show canvas
    canvas.style.display = 'block';
    const msg = canvas.parentElement.querySelector('.no-data-msg');
    if (msg) msg.style.display = 'none';
    
    const labels = hostnameData.map(d => d.hostname);
    const counts = hostnameData.map(d => d.count);

    if (charts.topSystems) charts.topSystems.destroy();

    charts.topSystems = new Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Events',
                data: counts,
                backgroundColor: '#00e676'
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { grid: { display: false } }
            }
        }
    });
}

function renderLoginRatio(ratioData, timeFilter = '24h') {
    const canvas = document.getElementById('loginRatioChart');
    if (!canvas) return;
    
    if (!ratioData || (ratioData.failed === 0 && ratioData.successful === 0)) {
        // Clear chart and show message
        if (charts.loginRatio) {
            charts.loginRatio.destroy();
            charts.loginRatio = null;
        }
        canvas.style.display = 'none';
        let msg = canvas.parentElement.querySelector('.no-data-msg');
        if (!msg) {
            msg = document.createElement('div');
            msg.className = 'no-data-msg';
            msg.style.cssText = 'display: flex; align-items: center; justify-content: center; height: 280px; opacity: 0.5;';
            msg.textContent = 'No login data available in logs';
            canvas.parentElement.appendChild(msg);
        }
        msg.style.display = 'flex';
        return;
    }

    // Hide message and show canvas
    canvas.style.display = 'block';
    const msg = canvas.parentElement.querySelector('.no-data-msg');
    if (msg) msg.style.display = 'none';

    if (charts.loginRatio) charts.loginRatio.destroy();

    charts.loginRatio = new Chart(canvas.getContext('2d'), {
        type: 'doughnut',
        data: {
            labels: ['Failed Logins', 'Successful Logins'],
            datasets: [{
                data: [ratioData.failed, ratioData.successful],
                backgroundColor: ['#ff5252', '#00e676'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'bottom' },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const label = context.label || '';
                            const value = context.parsed || 0;
                            const total = ratioData.failed + ratioData.successful;
                            const percentage = total > 0 ? ((value / total) * 100).toFixed(1) : 0;
                            return `${label}: ${value} (${percentage}%)`;
                        }
                    }
                }
            }
        }
    });
}

function renderMitreTechniques(mitreData, timeFilter = '24h') {
    const ctx = document.getElementById('mitreTechChart').getContext('2d');
    const labels = mitreData.map(d => d.technique);
    const counts = mitreData.map(d => d.count);

    if (charts.mitreTech) charts.mitreTech.destroy();

    charts.mitreTech = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Detections',
                data: counts,
                backgroundColor: '#ff5722'
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { grid: { display: false } }
            }
        }
    });
}

function renderGeoHeatmap(geoData, timeFilter = '24h') {
    const ctx = document.getElementById('geoHeatmapChart').getContext('2d');
    
    // Use bubble chart for geographic visualization
    const bubbleData = geoData.map(d => ({
        x: d.lon,
        y: d.lat,
        r: Math.sqrt(d.count) * 2,
        country: d.country,
        count: d.count
    }));

    if (charts.geoHeatmap) charts.geoHeatmap.destroy();

    charts.geoHeatmap = new Chart(ctx, {
        type: 'bubble',
        data: {
            datasets: [{
                label: 'Attacker Origins',
                data: bubbleData,
                backgroundColor: 'rgba(255, 82, 82, 0.6)',
                borderColor: '#ff5252',
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { 
                    title: { display: true, text: 'Longitude' },
                    grid: { color: 'rgba(255,255,255,0.05)' }
                },
                y: { 
                    title: { display: true, text: 'Latitude' },
                    grid: { color: 'rgba(255,255,255,0.05)' }
                }
            },
            plugins: {
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const point = context.raw;
                            return `${point.country}: ${point.count} events`;
                        }
                    }
                }
            }
        }
    });
}

function renderTopCommands(commandData, timeFilter = '24h') {
    const canvas = document.getElementById('topCommandsChart');
    if (!canvas) return;
    
    if (!commandData || commandData.length === 0) {
        // Clear chart and show message
        if (charts.topCommands) {
            charts.topCommands.destroy();
            charts.topCommands = null;
        }
        canvas.style.display = 'none';
        let msg = canvas.parentElement.querySelector('.no-data-msg');
        if (!msg) {
            msg = document.createElement('div');
            msg.className = 'no-data-msg';
            msg.style.cssText = 'display: flex; align-items: center; justify-content: center; height: 280px; opacity: 0.5;';
            msg.textContent = 'No command execution data available in logs';
            canvas.parentElement.appendChild(msg);
        }
        msg.style.display = 'flex';
        return;
    }
    
    // Hide message and show canvas
    canvas.style.display = 'block';
    const msg = canvas.parentElement.querySelector('.no-data-msg');
    if (msg) msg.style.display = 'none';
    
    const labels = commandData.map(d => d.command.substring(0, 50));
    const counts = commandData.map(d => d.count);

    if (charts.topCommands) charts.topCommands.destroy();

    charts.topCommands = new Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Executions',
                data: counts,
                backgroundColor: '#795548'
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { grid: { display: false } }
            }
        }
    });
}

// --- Filter Management ---

function setupFilterListeners(caseId) {
    // Setup listeners for all chart filter dropdowns
    document.querySelectorAll('.chart-filter').forEach(select => {
        const chartName = select.getAttribute('data-chart');
        
        // Restore saved filter state
        const savedFilter = localStorage.getItem(`filter_${chartName}`);
        if (savedFilter) {
            select.value = savedFilter;
            chartFilters[chartName] = savedFilter;
        }
        
        // Add change listener
        select.addEventListener('change', function() {
            const newFilter = this.value;
            chartFilters[chartName] = newFilter;
            localStorage.setItem(`filter_${chartName}`, newFilter);
            
            // Update specific chart based on chartName
            updateChart(caseId, chartName, newFilter);
        });
    });
}

function updateChart(caseId, chartName, timeFilter) {
    // Update individual chart based on its filter
    switch(chartName) {
        case 'timeline':
            renderTimeline(caseId);
            break;
        case 'topIps':
            fetch(`/api/dashboard/${caseId}?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderTopIps(data.stats.top_ips, timeFilter));
            break;
        case 'severity':
            fetch(`/api/dashboard/${caseId}?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderSeverityPie(data.stats.severity, timeFilter));
            break;
        case 'source':
            fetch(`/api/dashboard/${caseId}?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderSourceDist(data.stats.sources, timeFilter));
            break;
        case 'iocs':
            fetch(`/api/dashboard/${caseId}?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => updateIocList(data.iocs, timeFilter));
            break;
        case 'topUsers':
            fetch(`/api/dashboard/${caseId}/extended?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderTopUsers(data.top_users, timeFilter));
            break;
        case 'topSystems':
            fetch(`/api/dashboard/${caseId}/extended?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderTopSystems(data.top_hostnames, timeFilter));
            break;
        case 'loginRatio':
            fetch(`/api/dashboard/${caseId}/extended?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderLoginRatio(data.login_ratio, timeFilter));
            break;
        case 'mitreTech':
            fetch(`/api/dashboard/${caseId}/extended?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderMitreTechniques(data.mitre_techniques, timeFilter));
            break;
        case 'geoHeatmap':
            fetch(`/api/dashboard/${caseId}/extended?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderGeoHeatmap(data.geo_heatmap, timeFilter));
            break;
        case 'topCommands':
            fetch(`/api/dashboard/${caseId}/extended?time_range=${timeFilter}`)
                .then(res => res.json())
                .then(data => renderTopCommands(data.top_commands, timeFilter));
            break;
    }
}

function refreshDashboard(caseId) {
    fetch(`/api/dashboard/${caseId}?time_range=${currentTimeRange}`)
        .then(res => res.json())
        .then(data => {
            renderTimeline(data.stats.timeline);
            renderTopIps(data.stats.top_ips);
            renderSeverityPie(data.stats.severity);
            renderSourceDist(data.stats.sources);
            updateAlertsTable(data.alerts);
            updateAttackChain(data.sessions);
            updateIocList(data.iocs);
            updateStatsCounters(data.stats);
        });
    
    fetch(`/api/dashboard/${caseId}/extended?time_range=${currentTimeRange}`)
        .then(res => res.json())
        .then(data => {
            renderTopUsers(data.top_users);
            renderTopSystems(data.top_hostnames);
            renderLoginRatio(data.login_ratio);
            renderMitreTechniques(data.mitre_techniques);
            renderGeoHeatmap(data.geo_heatmap);
            renderTopCommands(data.top_commands);
        });
}

function updateTimelineGranularity(caseId) {
    fetch(`/api/dashboard/${caseId}/timeline?granularity=${currentGranularity}&time_range=${currentTimeRange}`)
        .then(res => res.json())
        .then(data => {
            if (charts.timeline) {
                charts.timeline.data.labels = data.map(d => d.bucket);
                charts.timeline.data.datasets[0].data = data.map(d => d.count);
                charts.timeline.options.plugins.title = {
                    display: true,
                    text: `Events per ${currentGranularity}`
                };
                charts.timeline.update();
            }
        });
}
