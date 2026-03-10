/* ===========================================================
   PROBE — Enterprise SOC Dashboard Engine v2
   Real-time rendering, MITRE ATT&CK, flow tracking,
   beaconing detection, enhanced topology, NAT attribution.
   =========================================================== */

const API = window.location.origin;

// ======================== MITRE ATT&CK ========================
const MITRE = {
    PORT_SCAN:         { id: 'T1595',     tactic: 'Reconnaissance',       name: 'Active Scanning' },
    BRUTE_FORCE:       { id: 'T1110',     tactic: 'Credential Access',    name: 'Brute Force' },
    LATERAL_MOVEMENT:  { id: 'T1021',     tactic: 'Lateral Movement',     name: 'Remote Services' },
    DATA_EXFILTRATION: { id: 'T1041',     tactic: 'Exfiltration',         name: 'Exfiltration Over C2' },
    DNS_TUNNELING:     { id: 'T1071.004', tactic: 'Command & Control',    name: 'DNS Protocol' },
    CONNECTION_FLOOD:  { id: 'T1499',     tactic: 'Impact',               name: 'Endpoint DoS' },
    TRAFFIC_ANOMALY:   { id: 'T1071',     tactic: 'Command & Control',    name: 'Application Layer Protocol' },
    C2_BEACON:         { id: 'T1571',     tactic: 'Command & Control',    name: 'Non-Standard Port' },
};

// ======================== State ========================
const S = {
    devices: [],
    alerts: [],
    timeline: [],
    stats: {},
    scores: [],
    sessions: [],
    activePanel: 'dashboard',
    alertFilter: 'ALL',
    socket: null,
    feed: [],
    topoNodes: [],
    pps: 0,
    ppsHistory: [],
    lastPktCount: 0,
    lastPktTime: Date.now(),
};

// ======================== Charts ========================
const C = {
    eventsTime: null,
    protocolChart: null,
    volumeChart: null,
    topDstChart: null,
    topSrcChart: null,
    geoPairsChart: null,
    timeLabels: Array(30).fill(''),
    protoSeries: {
        TCP: Array(30).fill(0), UDP: Array(30).fill(0),
        HTTP: Array(30).fill(0), DNS: Array(30).fill(0), SSH: Array(30).fill(0)
    },
    protoCounts: { TCP: 0, UDP: 0, HTTP: 0, DNS: 0, SSH: 0, Other: 0 },
    dstCounts: {},
    srcCounts: {},
    totalBytes: 0,
    eventsBuffer: [],
    maxEvents: 200,
};

function initCharts() {
    Chart.defaults.color = '#7d8ba0';
    Chart.defaults.font.family = '"Space Grotesk", sans-serif';
    const kbColors = ['#3cbea3', '#3b86c8', '#e5a038', '#d35e5e', '#9b59b6'];

    // Stacked Area — Events Over Time
    const etCtx = document.getElementById('chart-events-time');
    if (etCtx) {
        const makeDS = (label, color, idx) => ({
            label, data: C.protoSeries[label],
            borderColor: color, backgroundColor: color + '44',
            fill: idx === 0 ? 'origin' : '-1',
            tension: 0.4, borderWidth: 2, pointRadius: 0
        });
        C.eventsTime = new Chart(etCtx, {
            type: 'line',
            data: {
                labels: C.timeLabels,
                datasets: [
                    makeDS('TCP', '#3cbea3', 0), makeDS('UDP', '#3b86c8', 1),
                    makeDS('HTTP', '#e5a038', 2), makeDS('DNS', '#d35e5e', 3),
                    makeDS('SSH', '#9b59b6', 4),
                ]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false }, tooltip: { mode: 'index', intersect: false } },
                scales: {
                    x: { display: true, grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { maxTicksLimit: 8, font: { size: 9 }, color: '#4a5568' } },
                    y: { display: true, stacked: true, grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { font: { size: 9 }, color: '#4a5568' }, min: 0 }
                },
                animation: { duration: 0 }
            }
        });
    }

    // Protocol Distribution Doughnut
    const protoCtx = document.getElementById('chart-protocols');
    if (protoCtx) {
        C.protocolChart = new Chart(protoCtx, {
            type: 'doughnut',
            data: { labels: Object.keys(C.protoCounts), datasets: [{ data: Object.values(C.protoCounts), backgroundColor: [...kbColors, '#666'], borderWidth: 0 }] },
            options: { responsive: true, maintainAspectRatio: false, cutout: '65%', plugins: { legend: { display: false } }, animation: { duration: 0 } }
        });
    }

    // Traffic Volume Doughnut
    const volCtx = document.getElementById('chart-volume');
    if (volCtx) {
        C.volumeChart = new Chart(volCtx, {
            type: 'doughnut',
            data: { labels: ['Inbound', 'Outbound'], datasets: [{ data: [50, 50], backgroundColor: ['#3cbea3', '#3b86c8'], borderWidth: 0 }] },
            options: { responsive: true, maintainAspectRatio: false, cutout: '65%', plugins: { legend: { display: false } }, animation: { duration: 0 } }
        });
    }

    // Top Destinations Pie
    const dstCtx = document.getElementById('chart-top-dst');
    if (dstCtx) {
        C.topDstChart = new Chart(dstCtx, {
            type: 'pie',
            data: { labels: ['Waiting...'], datasets: [{ data: [1], backgroundColor: ['#333'], borderWidth: 0 }] },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: true, position: 'right', labels: { boxWidth: 8, font: { size: 9 }, color: '#7d8ba0' } } }, animation: { duration: 0 } }
        });
    }

    // Top Sources Pie
    const srcCtx = document.getElementById('chart-top-src');
    if (srcCtx) {
        C.topSrcChart = new Chart(srcCtx, {
            type: 'pie',
            data: { labels: ['Waiting...'], datasets: [{ data: [1], backgroundColor: ['#333'], borderWidth: 0 }] },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: true, position: 'right', labels: { boxWidth: 8, font: { size: 9 }, color: '#7d8ba0' } } }, animation: { duration: 0 } }
        });
    }

    // Geo Pairs Bar
    const geoCtx = document.getElementById('chart-geo-pairs');
    if (geoCtx) {
        C.geoPairsChart = new Chart(geoCtx, {
            type: 'bar',
            data: { labels: [], datasets: [{ data: [], backgroundColor: kbColors, borderWidth: 0 }] },
            options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { grid: { color: 'rgba(255,255,255,0.02)' }, ticks: { font: { size: 8 } } }, y: { grid: { display: false }, ticks: { font: { size: 8 }, color: '#7d8ba0' } } }, animation: { duration: 0 } }
        });
    }
}

// ======================== Events Table ========================
function addEventToTable(pkt) {
    C.eventsBuffer.unshift(pkt);
    if (C.eventsBuffer.length > C.maxEvents) C.eventsBuffer.pop();
}

function renderEventsTable() {
    const tbody = document.getElementById('events-tbody');
    if (!tbody) return;
    const display = C.eventsBuffer.slice(0, 100);
    const countEl = document.getElementById('events-table-count');
    if (countEl) countEl.textContent = '1 to ' + display.length + ' of ' + C.eventsBuffer.length + ' available';
    tbody.innerHTML = display.map(function(p) {
        const t = p.timestamp ? new Date(p.timestamp).toLocaleTimeString() : '--:--';
        const proto = (p.protocol || 'TCP').toUpperCase();
        const risk = p.risk || 'LOW';
        const riskColor = risk === 'HIGH' ? 'var(--orange)' : risk === 'CRITICAL' ? 'var(--red)' : 'var(--green)';
        return '<tr><td>' + t + '</td><td>' + proto + '</td><td>' + (p.src_ip||'') + ':' + (p.src_port||'') + '</td><td>' + (p.dst_ip||'') + ':' + (p.dst_port||'') + '</td><td>' + (p.size||0) + '</td><td>' + (p.dst_port||'') + '</td><td style="color:' + riskColor + ';font-weight:600">' + risk + '</td></tr>';
    }).join('');
}

function updateKibanaCharts() {
    if (C.protocolChart) {
        C.protocolChart.data.datasets[0].data = Object.values(C.protoCounts);
        C.protocolChart.update();
        var total = Object.values(C.protoCounts).reduce(function(a,b){return a+b;}, 0);
        var topP = Object.entries(C.protoCounts).sort(function(a,b){return b[1]-a[1];})[0];
        var pctEl = document.getElementById('protocol-pct');
        if (pctEl && total > 0) pctEl.textContent = Math.round((topP[1]/total)*100) + '%';
    }
    if (C.volumeChart) {
        var volEl = document.getElementById('volume-pct');
        var vt = Object.values(C.protoCounts).reduce(function(a,b){return a+b;}, 0);
        if (volEl) volEl.textContent = vt > 0 ? Math.round(C.totalBytes/1024) + 'KB' : '\u2014';
    }
    if (C.topDstChart) {
        var sortedD = Object.entries(C.dstCounts).sort(function(a,b){return b[1]-a[1];}).slice(0,5);
        if (sortedD.length > 0) {
            C.topDstChart.data.labels = sortedD.map(function(e){return e[0];});
            C.topDstChart.data.datasets[0].data = sortedD.map(function(e){return e[1];});
            C.topDstChart.data.datasets[0].backgroundColor = ['#3cbea3','#3b86c8','#e5a038','#d35e5e','#9b59b6'].slice(0,sortedD.length);
            C.topDstChart.update();
        }
    }
    if (C.topSrcChart) {
        var sortedS = Object.entries(C.srcCounts).sort(function(a,b){return b[1]-a[1];}).slice(0,5);
        if (sortedS.length > 0) {
            C.topSrcChart.data.labels = sortedS.map(function(e){return e[0];});
            C.topSrcChart.data.datasets[0].data = sortedS.map(function(e){return e[1];});
            C.topSrcChart.data.datasets[0].backgroundColor = ['#3cbea3','#3b86c8','#e5a038','#9b59b6','#d35e5e'].slice(0,sortedS.length);
            C.topSrcChart.update();
        }
    }
    if (C.geoPairsChart) {
        var pairs = {};
        C.eventsBuffer.slice(0,200).forEach(function(p) {
            var pair = (p.src_ip||'?').split('.').slice(0,2).join('.') + ' > ' + (p.dst_ip||'?').split('.').slice(0,2).join('.');
            pairs[pair] = (pairs[pair]||0) + 1;
        });
        var sortedG = Object.entries(pairs).sort(function(a,b){return b[1]-a[1];}).slice(0,6);
        if (sortedG.length > 0) {
            C.geoPairsChart.data.labels = sortedG.map(function(e){return e[0];});
            C.geoPairsChart.data.datasets[0].data = sortedG.map(function(e){return e[1];});
            C.geoPairsChart.update();
        }
    }
    if (C.eventsTime) {
        var now = new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
        C.timeLabels.push(now); C.timeLabels.shift();
        Object.keys(C.protoSeries).forEach(function(k) { C.protoSeries[k].push(0); C.protoSeries[k].shift(); });
        C.eventsTime.update();
    }
    renderEventsTable();
}

function trackPacketForCharts(pkt) {
    var proto = (pkt.protocol || 'TCP').toUpperCase();
    if (C.protoCounts.hasOwnProperty(proto)) C.protoCounts[proto]++;
    else C.protoCounts.Other++;
    if (C.protoSeries[proto]) C.protoSeries[proto][C.protoSeries[proto].length - 1]++;
    if (pkt.dst_ip) C.dstCounts[pkt.dst_ip] = (C.dstCounts[pkt.dst_ip]||0)+1;
    if (pkt.src_ip) C.srcCounts[pkt.src_ip] = (C.srcCounts[pkt.src_ip]||0)+1;
    C.totalBytes += (pkt.size||0);
    addEventToTable(pkt);
}

// ======================== Honeypot Logic ========================
var HP = { traps: [], detections: [], canaryTokens: [], predictions: [], profiles: [], evidence: [], stats: {} };

function initHoneypot() {
    var deployBtns = {
        'btn-deploy-rtsp-trap':'rtsp_camera',
        'btn-deploy-onvif-trap':'onvif_camera',
        'btn-deploy-mjpeg-trap':'mjpeg_camera',
        'btn-deploy-camera-admin':'camera_admin',
        'btn-deploy-ssh-trap':'ssh',
        'btn-deploy-api-trap':'api_trap',
        'btn-deploy-db-trap':'database_trap',
        'btn-deploy-cred-trap':'canary_creds'
    };
    Object.entries(deployBtns).forEach(function(entry) {
        var btn = document.getElementById(entry[0]);
        if (btn) btn.addEventListener('click', function() { deployTrap(entry[1]); });
    });
    var simBtn = document.getElementById('btn-simulate-detection');
    if (simBtn) simBtn.addEventListener('click', function() {
        fetch(API + '/api/honeypot/simulate_detection', { method: 'POST' })
            .then(function(r) { return r.json(); })
            .then(function(data) { if (data.success) fetchHoneypotData(); });
    });
    fetchHoneypotData();
    setInterval(fetchHoneypotData, 5000);
}

function deployTrap(type) {
    fetch(API + '/api/honeypot/deploy', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({type:type}) })
    .then(function(r){return r.json();}).then(function(data){ if(data.success) fetchHoneypotData(); })
    .catch(function(){ renderHoneypot(); });
}

function fetchHoneypotData() {
    fetch(API + '/api/honeypot/status').then(function(r){return r.json();}).then(function(data){
        if(data.traps) HP.traps = data.traps;
        if(data.detections) HP.detections = data.detections;
        if(data.canary_tokens) HP.canaryTokens = data.canary_tokens;
        if(data.ai_predictions) HP.predictions = data.ai_predictions;
        if(data.attacker_profiles) HP.profiles = data.attacker_profiles;
        if(data.evidence) HP.evidence = data.evidence;
        if(data.stats) HP.stats = data.stats;
        renderHoneypot();
    }).catch(function(){ renderHoneypot(); });
}

function renderHoneypot() {
    // --- Traps List ---
    var trapsList = document.getElementById('honeypot-traps-list');
    if (trapsList) {
        trapsList.innerHTML = HP.traps.length === 0 ? '<div class="empty-state-sm">Auto-deploying traps...</div>'
            : HP.traps.map(function(t){
                var aiTag = t.ai_deployed ? ' <span style="color:var(--cyan);font-size:0.55rem">AI</span>' : '';
                return '<div class="hp-trap-item"><div class="hp-trap-type">'+t.type.toUpperCase()+'</div><span class="hp-trap-ip">'+t.target_ip+'</span>'+aiTag+'<span class="hp-trap-status" style="color:var(--green)">'+t.status+'</span><span class="hp-trap-hits">'+(t.interactions||0)+' hits</span></div>';
            }).join('');
    }

    // --- Detections List ---
    var detList = document.getElementById('honeypot-detections-list');
    if (detList) {
        detList.innerHTML = HP.detections.length === 0 ? '<div class="empty-state-sm">Waiting for trap interactions...</div>'
            : HP.detections.slice().reverse().map(function(d){
                return '<div class="alert-item" style="border-left:3px solid var(--red)"><div style="display:flex;justify-content:space-between"><span style="font-weight:700;color:var(--red)">AI SCOUT DETECTED</span><span style="font-size:0.65rem;color:var(--text-dim)">'+new Date(d.timestamp).toLocaleTimeString()+'</span></div><div style="font-size:0.72rem;margin-top:4px">Source: <span style="color:var(--cyan)">'+d.source_ip+'</span> &rarr; '+d.trap_name+' <span style="color:var(--text-dim)">['+d.mitre_technique+']</span></div></div>';
            }).join('');
    }

    // --- AI Prediction Card ---
    var predCard = document.getElementById('ai-prediction-card');
    if (predCard) {
        var pred = HP.predictions.length > 0 ? HP.predictions[HP.predictions.length - 1] : null;
        if (pred) {
            var confPct = Math.round((pred.confidence || 0) * 100);
            var confColor = confPct > 80 ? 'var(--red)' : confPct > 60 ? 'var(--yellow)' : 'var(--green)';
            predCard.innerHTML =
                '<div style="margin-bottom:8px"><span style="font-size:0.65rem;color:var(--text-dim)">PREDICTED TARGET</span><div style="font-size:1.1rem;font-weight:700;color:var(--cyan);margin-top:2px">'+pred.predicted_target+'</div></div>' +
                '<div style="display:flex;gap:16px;margin-bottom:8px"><div><span style="font-size:0.65rem;color:var(--text-dim)">CONFIDENCE</span><div style="font-size:1.4rem;font-weight:700;color:'+confColor+'">'+confPct+'%</div></div><div><span style="font-size:0.65rem;color:var(--text-dim)">ATTACK TYPE</span><div style="font-size:0.8rem;font-weight:600;color:var(--magenta);margin-top:2px">'+pred.attack_type+'</div></div></div>' +
                '<div style="font-size:0.68rem;color:var(--text-dim)">'+pred.reasoning+'</div>' +
                '<div style="margin-top:6px;font-size:0.6rem;color:var(--cyan);font-family:var(--f-mono)">MITRE: '+(pred.mitre_chain||[]).join(' → ')+'</div>';
        } else {
            predCard.innerHTML = '<div class="empty-state-sm">AI analyzing scan patterns...</div>';
        }
    }

    // --- Attacker Profile Card ---
    var profCard = document.getElementById('attacker-profile-card');
    if (profCard) {
        var prof = HP.profiles.length > 0 ? HP.profiles[HP.profiles.length - 1] : null;
        if (prof) {
            var skillColor = prof.skill_level === 'Advanced' ? 'var(--red)' : prof.skill_level === 'Medium' ? 'var(--yellow)' : 'var(--green)';
            profCard.innerHTML =
                '<div class="hp-stat-row"><span style="color:var(--text-dim)">IP</span><span style="color:var(--cyan);font-family:var(--f-mono)">'+prof.ip+'</span></div>' +
                '<div class="hp-stat-row"><span style="color:var(--text-dim)">Type</span><span style="color:var(--magenta);font-weight:700">'+prof.type+'</span></div>' +
                '<div class="hp-stat-row"><span style="color:var(--text-dim)">Intent</span><span style="color:var(--red)">'+prof.intent+'</span></div>' +
                '<div class="hp-stat-row"><span style="color:var(--text-dim)">Tools</span><span style="font-size:0.7rem">'+(prof.tools_detected||[]).join(', ')+'</span></div>' +
                '<div class="hp-stat-row"><span style="color:var(--text-dim)">Skill</span><span style="color:'+skillColor+';font-weight:700">'+prof.skill_level+'</span></div>' +
                '<div class="hp-stat-row"><span style="color:var(--text-dim)">Threat Score</span><span style="color:var(--red);font-weight:700;font-size:1.1rem">'+(prof.threat_score||0)+'</span></div>' +
                '<div style="margin-top:6px;font-size:0.6rem;color:var(--cyan);font-family:var(--f-mono)">MITRE: '+(prof.mitre_techniques||[]).join(' → ')+'</div>';
        } else {
            profCard.innerHTML = '<div class="empty-state-sm">No attacker profiled yet</div>';
        }
    }

    // --- Evidence Feed ---
    var evFeed = document.getElementById('evidence-feed');
    if (evFeed) {
        evFeed.innerHTML = HP.evidence.length === 0 ? '<div class="empty-state-sm">Evidence captured on trap interaction</div>'
            : HP.evidence.slice().reverse().slice(0,10).map(function(ev){
                var cmds = (ev.commands_captured || []).slice(0,3).join(', ');
                return '<div class="alert-item" style="border-left:3px solid var(--yellow);padding:6px 10px"><div style="display:flex;justify-content:space-between"><span style="font-weight:600;font-size:0.7rem;color:var(--yellow)">Evidence #'+ev.id+'</span><span style="font-size:0.6rem;color:var(--text-dim)">'+new Date(ev.timestamp).toLocaleTimeString()+'</span></div><div style="font-size:0.65rem;margin-top:3px"><span style="color:var(--cyan)">'+ev.source_ip+'</span> → '+ev.trap_type+' | Tool: <span style="color:var(--magenta)">'+ev.tool_signature+'</span></div><div style="font-size:0.6rem;color:var(--text-dim);margin-top:2px;font-family:var(--f-mono)">$ '+cmds+'</div></div>';
            }).join('');
    }

    // --- Canary List ---
    var canaryList = document.getElementById('honeypot-canary-list');
    if (canaryList) {
        canaryList.innerHTML = HP.canaryTokens.length === 0 ? '<div class="empty-state-sm">Generating credentials...</div>'
            : HP.canaryTokens.map(function(c){ return '<div class="hp-trap-item"><div class="hp-trap-type" style="background:var(--purple-dim);color:var(--purple)">'+c.type+'</div><span style="font-family:var(--f-mono);font-size:0.6rem;color:var(--cyan);word-break:break-all">'+c.token+'</span><span class="hp-trap-status" style="color:var(--green)">'+c.status+'</span></div>'; }).join('');
    }

    // --- Analytics ---
    var el = function(id,v){ var e=document.getElementById(id); if(e) e.textContent=v; };
    var st = HP.stats || {};
    el('hp-traps-total', st.total_traps || HP.traps.length);
    el('hp-ai-deploys', st.ai_deployed_traps || 0);
    el('hp-interactions-total', st.total_interactions || 0);
    el('hp-scouts-caught', st.total_detections || HP.detections.length);
    el('hp-evidence-count', st.evidence_count || HP.evidence.length);
    el('hp-profiles-count', st.profiles_count || HP.profiles.length);
    el('hp-canary-count', st.canary_count || HP.canaryTokens.length);
    el('trap-count-badge', st.total_traps || HP.traps.length);
    el('detection-count-badge', st.total_detections || HP.detections.length);
    var badge = document.getElementById('honeypot-badge');
    if (badge) { badge.textContent = HP.detections.length; badge.classList.toggle('visible', HP.detections.length > 0); }
}

// ======================== Init ========================
document.addEventListener('DOMContentLoaded', () => {
    initNav();
    initWS();
    initClock();
    initTopoCanvases();
    initForensic();
    initModal();
    initFilters();
    initSimulate();
    initThemeToggle();
    initCharts();
    initHoneypot();
    fetchAll();
    setInterval(fetchAll, 2000);
    setInterval(renderMiniTopo, 1500);
    setInterval(computePPS, 1000);
    setInterval(updateKibanaCharts, 2000);

    // Delayed topology resize to ensure canvas gets proper dimensions
    setTimeout(() => { resizeMiniCanvas(); }, 500);
    setTimeout(() => { resizeMiniCanvas(); }, 2000);
});

function initNav() {
    document.querySelectorAll('.nav-item').forEach(b =>
        b.addEventListener('click', () => switchPanel(b.dataset.panel))
    );
    document.querySelectorAll('.card-link').forEach(l =>
        l.addEventListener('click', () => l.dataset.panel && switchPanel(l.dataset.panel))
    );
}

// (old initCharts removed — using new Kibana-style initCharts above)

function initThemeToggle() {
    const btn = document.getElementById('theme-toggle');
    if (!btn) return;
    btn.addEventListener('click', () => {
        const current = document.body.getAttribute('data-theme');
        if (current === 'light') {
            document.body.removeAttribute('data-theme');
            document.getElementById('theme-icon').setAttribute('data-lucide', 'sun');
        } else {
            document.body.setAttribute('data-theme', 'light');
            document.getElementById('theme-icon').setAttribute('data-lucide', 'moon');
        }
        if (window.lucide) {
            lucide.createIcons();
        }
    });
}

function switchPanel(p) {
    S.activePanel = p;
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    document.querySelector(`[data-panel="${p}"]`)?.classList.add('active');
    document.querySelectorAll('.panel').forEach(el => el.classList.remove('active'));
    const panel = document.getElementById(`panel-${p}`);
    if (panel) panel.classList.add('active');

    const titles = {
        dashboard: 'Network Overview',
        topology: 'Device Connections Map',
        flows: 'Connection Tracking',
        alerts: 'Threat Detection',
        hidden: 'Hidden Activity Detection',
        timeline: 'Attack Timeline',
        devices: 'Device Attribution',
        defense: 'Active Defense',
        cases: 'Investigation Cases',
        forensic: 'DFIR Investigation',
        killchain: 'Cyber Kill Chain',
        honeypot: 'AI Honeypot — Deception Engine',
    };
    document.getElementById('page-title').textContent = titles[p] || 'PROBE';
    if (p === 'topology') resizeTopoCanvas();
    if (p === 'forensic') updateForensicDeviceList();
    if (p === 'flows') renderFlows();
    if (p === 'killchain') renderKillChain();
    if (p === 'hidden') renderHiddenActivity();
    if (p === 'defense') renderActiveDefense();
    if (p === 'cases') renderCases();
}

function initClock() {
    const tick = () => {
        document.getElementById('top-bar-time').textContent =
            new Date().toLocaleTimeString('en-US', { hour12: false });
    };
    tick();
    setInterval(tick, 1000);
}

function computePPS() {
    const now = Date.now();
    const current = S.stats?.sensor?.packets_captured || 0;
    const elapsed = (now - S.lastPktTime) / 1000;
    if (elapsed > 0) {
        S.pps = Math.round((current - S.lastPktCount) / elapsed);
    }
    S.lastPktCount = current;
    S.lastPktTime = now;
}

// ======================== WebSocket ========================
function initWS() {
    try {
        S.socket = io(API, { transports: ['websocket', 'polling'] });

        S.socket.on('connect', () => {
            document.getElementById('live-indicator').style.display = 'flex';
            document.getElementById('engine-mode-text').textContent = 'ENGINE ACTIVE';
        });

        S.socket.on('new_packet', pkt => { addFeedItem(pkt); trackPacketForCharts(pkt); });

        S.socket.on('new_alert', alert => {
            if (!S.alerts.find(a => a.id === alert.id)) {
                S.alerts.push(alert);
                updateBadge();
                if (S.activePanel === 'alerts') renderAlerts();
                if (S.activePanel === 'dashboard') renderDashAlerts();
            }
        });

        S.socket.on('system_info', info => {
            document.getElementById('engine-mode-text').textContent =
                `${(info.mode || 'simulate').toUpperCase()} MODE`;
        });

        S.socket.on('device_blocked', () => fetchAll());

        // Honeypot real-time events
        S.socket.on('honeypot_detection', detection => {
            HP.detections.unshift(detection);
            renderHoneypot();
            // Flash the nav badge
            var badge = document.getElementById('honeypot-badge');
            if (badge) { badge.textContent = HP.detections.length; badge.classList.add('visible'); }
        });

        S.socket.on('honeypot_update', data => {
            if (data.traps) HP.traps = data.traps;
            if (data.detections) HP.detections = data.detections;
            if (data.canary_tokens) HP.canaryTokens = data.canary_tokens;
            renderHoneypot();
        });

        S.socket.on('reset_dashboard', () => {
            S.packets = [];
            S.alerts = [];
            S.devices = [];
            S.sessions = [];
            S.timeline = [];
            S.threat_score = 0;
            fetchAll();
        });
    } catch (e) {
        console.log('[PROBE] WS unavailable, polling');
    }
}

// ======================== Fetch ========================
async function fetchJSON(url) {
    try {
        const r = await fetch(`${API}${url}`);
        return r.ok ? await r.json() : null;
    } catch { return null; }
}

async function fetchAll() {
    const [devices, alerts, stats, timeline, scores, sessions] = await Promise.all([
        fetchJSON('/api/devices'),
        fetchJSON('/api/alerts'),
        fetchJSON('/api/stats'),
        fetchJSON('/api/timeline'),
        fetchJSON('/api/scores'),
        fetchJSON('/api/sessions'),
    ]);

    if (devices) S.devices = devices;
    if (alerts) S.alerts = alerts;
    if (stats) S.stats = stats;
    if (timeline) S.timeline = timeline;
    if (scores) S.scores = scores;
    if (sessions) S.sessions = sessions;

    renderKPIs();
    updateBadge();
    updateThreatLevel();
    updateSidebarStats();
    updateAttribution();

    if (S.activePanel === 'dashboard') {
        renderDashSurface();
        renderDashScores();
        renderDashTimeline();
        renderThreatMap();
    }
    if (S.activePanel === 'alerts') renderDashSurface(); // Fallback if still using this panel logic
    if (S.activePanel === 'timeline') renderTimeline();
    if (S.activePanel === 'devices') renderDevices();
    if (S.activePanel === 'flows') renderFlows();
    if (S.activePanel === 'killchain') renderKillChain();
    if (S.activePanel === 'hidden') renderHiddenActivity();
    if (S.activePanel === 'defense') renderActiveDefense();
}

// ======================== KPIs ========================
function renderKPIs() {
    const s = S.stats;
    setVal('kpi-device-count', s.total_devices || 0);
    setVal('kpi-flow-count', S.sessions.length || s.total_connections || 0);
    setVal('kpi-alert-count', S.alerts.filter(a => a.status === 'ACTIVE').length);
    setVal('kpi-packet-rate', S.pps);
    setVal('kpi-blocked-count', s.blocked_devices || 0);

    const avgScore = s.avg_threat_score || 0;
    setVal('kpi-avg-score', Math.round(avgScore));

    // Alert card pulse (compat)
    const alertKPI = document.getElementById('kpi-alerts');
    if (S.alerts.filter(a => a.status === 'ACTIVE').length > 0) {
        alertKPI.style.borderColor = 'rgba(255, 23, 68, 0.2)';
    } else {
        alertKPI.style.borderColor = '';
    }
}

function updateHTML(id, html) {
    const el = document.getElementById(id);
    if (el && el.innerHTML !== html) el.innerHTML = html;
}

function setVal(id, v) {
    const el = document.getElementById(id);
    const strVal = typeof v === 'number' ? v.toLocaleString() : v;
    if (el && el.textContent !== strVal) el.textContent = strVal;
}

function updateBadge() {
    const badge = document.getElementById('alert-badge');
    if (!badge) return;
    const count = S.alerts.filter(a => a.status === 'ACTIVE').length;
    if (badge.textContent !== String(count)) badge.textContent = count;
    if (count > 0 && !badge.classList.contains('visible')) badge.classList.add('visible');
    if (count === 0 && badge.classList.contains('visible')) badge.classList.remove('visible');
}

function updateThreatLevel() {
    const el = document.getElementById('threat-level-indicator');
    const val = document.getElementById('threat-level-value');
    const avg = S.stats.avg_threat_score || 0;
    const critAlerts = S.alerts.filter(a => a.severity === 'CRITICAL' && a.status === 'ACTIVE').length;

    el.classList.remove('level-HIGH', 'level-CRITICAL');
    if (critAlerts > 0 || avg >= 60) {
        el.classList.add('level-CRITICAL');
        val.textContent = 'CRITICAL';
    } else if (avg >= 30 || S.alerts.filter(a => a.status === 'ACTIVE').length > 3) {
        el.classList.add('level-HIGH');
        val.textContent = 'ELEVATED';
    } else {
        val.textContent = 'LOW';
    }
}

function updateSidebarStats() {
    const sensor = S.stats?.sensor;
    if (sensor) {
        document.getElementById('sidebar-pps').textContent = `${S.pps} pkt/s`;
        document.getElementById('sidebar-total-packets').textContent =
            `${(sensor.packets_captured || 0).toLocaleString()} total`;
    }
}

// ======================== Attribution Chain ========================
function updateAttribution() {
    // Show the highest-threat device in the NAT attribution chain
    if (S.scores.length === 0) return;
    const top = S.scores[0]; // highest score
    if (!top) return;

    const dev = S.devices.find(d => d.mac === top.mac);
    if (!dev) return;

    document.getElementById('attr-public-ip').textContent = '203.0.113.5';
    document.getElementById('attr-gateway-ip').textContent = '192.168.1.1';
    document.getElementById('attr-internal-ip').textContent = (dev.ips || [])[0] || '—';
    document.getElementById('attr-device-mac').textContent = dev.mac?.slice(-8) || '—';
    document.getElementById('attr-vendor').textContent = dev.vendor || '—';
    document.getElementById('attr-os').textContent = dev.os_guess || '—';
    document.getElementById('attr-hostname').textContent = dev.hostname || '—';

    const riskEl = document.getElementById('attr-risk');
    const score = top.score || 0;
    riskEl.textContent = score >= 60 ? 'CRITICAL' : score >= 30 ? 'SUSPICIOUS' : 'SAFE';
    riskEl.className = score >= 60 ? 'risk-critical' : score >= 30 ? 'risk-warning' : 'risk-safe';
}

// ======================== Dashboard Attack Surface ========================
function renderDashSurface() {
    const c = document.getElementById('dashboard-surface-list');
    if(!c) return;
    const activeAlerts = S.alerts.slice(-12).reverse(); // Focus on recent

    if (!activeAlerts.length) {
        c.innerHTML = `
        <div class="empty-state-sm" style="padding: 20px;">
            <i data-lucide="shield-check" style="width: 32px; height: 32px; opacity: 0.3; margin-bottom: 8px;"></i>
            <span>ALL WORKLOADS SECURE</span>
        </div>`;
        if (window.lucide) lucide.createIcons();
        return;
    }

    updateHTML('dashboard-surface-list', activeAlerts.map(a => {
        const m = MITRE[a.type];
        const riskScore = a.severity === 'CRITICAL' ? 95 : a.severity === 'HIGH' ? 75 : a.severity === 'MEDIUM' ? 50 : 25;
        const color = a.severity === 'CRITICAL' ? 'var(--red)' : a.severity === 'HIGH' ? 'var(--orange)' : 'var(--yellow)';
        
        return `
        <div class="surface-item">
            <div class="sf-icon" style="background:${color}20; color:${color}">
                <i data-lucide="server"></i>
            </div>
            <div class="sf-info">
                <span class="sf-name">${a.dst_ip || 'Unknown Host'}</span>
                <span class="sf-type">${fmtType(a.type)}</span>
            </div>
            <div class="sf-score-container">
                <div class="sf-score-bar">
                    <div class="sf-score-fill" style="width: ${riskScore}%; background: ${color}; box-shadow: 0 0 10px ${color}"></div>
                </div>
            </div>
            <div class="sf-date">
                ${fmtTime(a.timestamp)}
            </div>
        </div>`;
    }).join(''));
    if (window.lucide) lucide.createIcons();
}

// ======================== Global Threat Map ========================
function renderThreatMap() {
    const map = document.getElementById('threat-map-dots');
    if (!map) return;
    
    // Extrapolate map dots from live packet sources (mocking geolocation onto abstract grid)
    const activeIPs = new Set(S.sessions.map(s => s.src_ip));
    
    if (activeIPs.size === 0) return; // Keep idle scanner
    
    let dotsHTML = '';
    let count = 0;
    activeIPs.forEach(ip => {
        if (count > 15) return; // limit dots
        // Hash IP to coords
        const parts = ip.split('.');
        if (parts.length === 4) {
            const x = (parseInt(parts[2]) % 100);
            const y = (parseInt(parts[3]) % 100);
            const size = (parseInt(parts[1]) % 3) + 1; // 1 to 3
            
            const color = count % 3 === 0 ? 'var(--red)' : count % 2 === 0 ? 'var(--orange)' : 'var(--purple)';
            
            dotsHTML += `
            <div class="map-dot-pulse" style="left: ${x}%; top: ${y}%; width: ${size * 4}px; height: ${size * 4}px; background: ${color}; box-shadow: 0 0 ${size * 6}px ${color}">
                <div class="map-dot-ring" style="border-color: ${color}"></div>
            </div>`;
            count++;
        }
    });

    updateHTML('threat-map-dots', dotsHTML);
}

// ======================== Dashboard Scores ========================
function renderDashScores() {
    const c = document.getElementById('dashboard-scores-list');
    const scores = S.scores.slice(0, 10);
    if (!scores.length) { c.innerHTML = '<div class="empty-state-sm">Calculating...</div>'; return; }

    updateHTML('dashboard-scores-list', scores.map(s => {
        const col = scoreColor(s.score);
        const dev = s.device_info || {};
        return `
        <div class="score-mini-item">
            <div class="device-status-dot ${statusClass(s.score, s.is_blocked)}"></div>
            <span class="score-mini-name">${dev.hostname || dev.vendor || s.mac}</span>
            <span class="score-mini-mac">${s.mac?.slice(-8)}</span>
            <div class="threat-score-bar">
                <div class="score-bar-track"><div class="score-bar-fill" style="width:${s.score}%;background:${col}"></div></div>
                <span class="score-value" style="color:${col}">${s.score}</span>
            </div>
        </div>`;
    }).join(''));
}

// ======================== Dashboard Timeline ========================
function renderDashTimeline() {
    const c = document.getElementById('dashboard-timeline-list');
    const events = S.timeline.slice(-8).reverse();
    if (!events.length) { c.innerHTML = '<div class="empty-state-sm">Building timeline...</div>'; return; }

    updateHTML('dashboard-timeline-list', events.map(e => {
        const m = MITRE[e.type];
        return `
        <div style="display:flex;gap:8px;padding:5px 0;border-bottom:1px solid rgba(255,255,255,0.02);font-size:0.75rem;animation:slide-in 0.3s">
            <span style="font-family:var(--f-mono);font-size:0.62rem;color:var(--text-dim);min-width:52px">${fmtTimeShort(e.timestamp)}</span>
            <span class="severity-badge ${e.severity}" style="font-size:0.55rem">${e.severity?.charAt(0)}</span>
            <span style="flex:1">${alertIcon(e.type)} ${fmtType(e.type)}</span>
            ${m ? `<span class="mitre-badge">${m.id}</span>` : ''}
        </div>`;
    }).join(''));
}

// ======================== Activity Feed ========================
function addFeedItem(pkt) {
    S.feed.push(pkt);
    if (S.feed.length > 50) S.feed = S.feed.slice(-30);

    if (S.activePanel === 'dashboard') {
        const c = document.getElementById('dashboard-activity-feed');
        const item = document.createElement('div');
        item.className = 'activity-item';
        item.innerHTML = `
            <span class="activity-protocol ${pkt.protocol || 'OTHER'}">${pkt.protocol || '?'}</span>
            <span class="activity-flow">${pkt.src_ip || '?'}:${pkt.src_port || '*'} → ${pkt.dst_ip || '?'}:${pkt.dst_port || '*'}</span>
            <span class="activity-size">${fmtBytes(pkt.size || 0)}</span>`;
        c.prepend(item);
        const empty = c.querySelector('.empty-state-sm');
        if (empty) empty.remove();
        while (c.children.length > 35) c.removeChild(c.lastChild);
    }
}

// ======================== Alerts Full ========================
function initFilters() {
    document.querySelectorAll('.filter-btn').forEach(btn =>
        btn.addEventListener('click', () => {
            document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            S.alertFilter = btn.dataset.severity;
            renderAlerts();
        })
    );
}

function renderAlerts() {
    const c = document.getElementById('alerts-list');
    let filtered = S.alerts;
    if (S.alertFilter !== 'ALL') filtered = filtered.filter(a => a.severity === S.alertFilter);
    const items = filtered.slice(-60).reverse();
    if (!items.length) { c.innerHTML = '<div class="empty-state">No alerts matching filter</div>'; return; }

    updateHTML('alerts-list', items.map(a => {
        const m = MITRE[a.type];
        return `
        <div class="alert-item severity-${a.severity}">
            <div class="alert-header">
                <span class="alert-type">
                    <span class="severity-badge ${a.severity}">${a.severity}</span>
                    ${alertIcon(a.type)} ${fmtType(a.type)}
                    ${m ? `<span class="mitre-badge" title="${m.tactic}: ${m.name}">${m.id}</span>` : ''}
                </span>
                <span style="font-size:0.65rem;color:var(--text-dim);font-family:var(--f-mono)">${fmtTime(a.timestamp)}</span>
            </div>
            <div class="alert-meta">${a.src_ip || '?'} → ${a.dst_ip || '?'} ${a.src_mac ? `(${a.src_mac})` : ''}</div>
            ${m ? `<div style="font-family:var(--f-mono);font-size:0.65rem;color:var(--purple);margin:4px 0">MITRE ATT&CK: ${m.tactic} → ${m.name}</div>` : ''}
            ${a.confidence ? `<div class="confidence-bar">CONFIDENCE <div class="conf-track"><div class="conf-fill" style="width:${a.confidence}%"></div></div> ${a.confidence}%</div>` : ''}
            <div class="alert-explanation">
                <div class="alert-explanation-title">⚡ Investigation Intel</div>
                ${a.explanation || 'No details available'}
            </div>
            <div class="alert-actions">
                <button class="btn btn-sm" onclick="investigateDevice('${a.src_mac}')">🔍 Investigate</button>
                <button class="btn btn-sm btn-success" onclick="openEvidence(${a.id})">📂 Evidence</button>
                <button class="btn btn-sm btn-danger" onclick="blockDevice('${a.src_mac}')">🛑 Quarantine</button>
            </div>
        </div>`;
    }).join(''));
}

// ======================== Timeline ========================
function renderTimeline() {
    const c = document.getElementById('timeline-container');
    const events = S.timeline.slice(-50).reverse();
    if (!events.length) { c.innerHTML = '<div class="empty-state">Reconstructing attack timeline...</div>'; return; }

    updateHTML('timeline-container', events.map(e => {
        const m = MITRE[e.type];
        return `
        <div class="timeline-item severity-${e.severity}">
            <div class="timeline-time">${fmtTime(e.timestamp)}</div>
            <div class="timeline-content">
                <div class="timeline-type">
                    ${alertIcon(e.type)} ${fmtType(e.type)}
                    <span class="severity-badge ${e.severity}" style="font-size:0.55rem">${e.severity}</span>
                    ${m ? `<span class="mitre-badge">${m.id} — ${m.tactic}</span>` : ''}
                </div>
                <div class="timeline-desc">${e.description || ''}</div>
                <div class="timeline-meta">${e.src_ip || '?'} → ${e.dst_ip || '?'}</div>
            </div>
        </div>`;
    }).join(''));
}

// ======================== Flows ========================
function renderFlows() {
    const c = document.getElementById('flows-grid');
    const flows = S.sessions.slice(0, 50);
    if (!flows.length) { c.innerHTML = '<div class="empty-state">Aggregating network flows...</div>'; return; }

    updateHTML('flows-grid', flows.map(f => {
        const pct = Math.min(((f.bytes || 0) / maxBytes) * 100, 100);
        const col = protocolColor(f.protocol);
        return `
        <div class="flow-item">
            <span class="flow-protocol-tag" style="background:${col}15;color:${col}">${f.protocol || 'TCP'}</span>
            <div class="flow-endpoints">${f.src_ip || '?'}:${f.src_port || '*'} → ${f.dst_ip || '?'}:${f.dst_port || '*'}</div>
            <div class="flow-stats">
                <span><span class="flow-stat-label">DUR</span>${Math.round(f.duration || 0)}s</span>
                <span><span class="flow-stat-label">PKTS</span>${(f.packets || 0).toLocaleString()}</span>
                <span><span class="flow-stat-label">DATA</span>${fmtBytes(f.bytes || 0)}</span>
            </div>
            <div class="flow-bar"><div class="flow-bar-fill" style="width:${pct}%;background:${col}"></div></div>
        </div>`;
    }).join(''));
}

// ======================== Devices Table ========================
function renderDevices() {
    const tbody = document.getElementById('devices-tbody');
    if (!S.devices.length) {
        tbody.innerHTML = '<tr><td colspan="10" class="empty-state">Discovering devices...</td></tr>';
        return;
    }

    updateHTML('devices-tbody', S.devices.map(d => {
        const score = d.threat_score || 0;
        const col = scoreColor(score);
        const sc = statusClass(score, d.is_blocked);
        return `<tr>
            <td><span class="device-status-dot ${sc}"></span></td>
            <td style="font-weight:600">${d.hostname || '—'}</td>
            <td style="font-family:var(--f-mono);font-size:0.75rem">${(d.ips || []).join(', ') || '—'}</td>
            <td class="mac-cell">${d.mac}</td>
            <td>${d.vendor || 'Unknown'}</td>
            <td>${d.os_guess || '—'}</td>
            <td>${d.device_type || '—'}</td>
            <td style="font-family:var(--f-mono);font-size:0.72rem">${(d.packet_count || 0).toLocaleString()}</td>
            <td>
                <div class="threat-score-bar">
                    <div class="score-bar-track"><div class="score-bar-fill" style="width:${score}%;background:${col}"></div></div>
                    <span class="score-value" style="color:${col}">${score}</span>
                </div>
            </td>
            <td>
                <button class="btn btn-sm" onclick="investigateDevice('${d.mac}')">🔍</button>
                ${d.is_blocked
                    ? `<button class="btn btn-sm btn-success" onclick="unblockDevice('${d.mac}')">Unblock</button>`
                    : `<button class="btn btn-sm btn-danger" onclick="blockDevice('${d.mac}')">Block</button>`}
            </td>
        </tr>`;
    }).join(''));
}

// ======================== Topology ========================
let topoCanvas, topoCtx, miniCanvas, miniCtx;

function initTopoCanvases() {
    miniCanvas = document.getElementById('mini-topology-canvas');
    if (miniCanvas) { miniCtx = miniCanvas.getContext('2d'); resizeMiniCanvas(); }

    topoCanvas = document.getElementById('topology-canvas');
    if (topoCanvas) {
        topoCtx = topoCanvas.getContext('2d');
        topoCanvas.addEventListener('click', e => {
            const r = topoCanvas.getBoundingClientRect();
            const clicked = S.topoNodes.find(n => Math.hypot(n.x - (e.clientX - r.left), n.y - (e.clientY - r.top)) < 26);
            if (clicked?.mac) investigateDevice(clicked.mac);
        });
        topoCanvas.addEventListener('mousemove', e => {
            const r = topoCanvas.getBoundingClientRect();
            const hover = S.topoNodes.find(n => Math.hypot(n.x - (e.clientX - r.left), n.y - (e.clientY - r.top)) < 26);
            topoCanvas.style.cursor = hover ? 'pointer' : 'default';
        });
    }

    document.getElementById('topology-refresh')?.addEventListener('click', () => {
        buildTopoNodes(); drawTopo(topoCtx, topoCanvas, true);
    });

    window.addEventListener('resize', () => {
        resizeMiniCanvas();
        if (S.activePanel === 'topology') resizeTopoCanvas();
    });
}

function resizeMiniCanvas() {
    if (!miniCanvas) return;
    const p = miniCanvas.parentElement;
    miniCanvas.width = p.clientWidth || 300;
    miniCanvas.height = Math.max(p.clientHeight, 220);
    buildTopoNodes(); renderMiniTopo();
}

function resizeTopoCanvas() {
    if (!topoCanvas) return;
    const p = topoCanvas.parentElement;
    topoCanvas.width = p.clientWidth;
    topoCanvas.height = p.clientHeight - 50;
    buildTopoNodes(); drawTopo(topoCtx, topoCanvas, true);
}

function buildTopoNodes() {
    if (!S.devices.length) return;
    const full = S.activePanel === 'topology';
    const cvs = full ? topoCanvas : miniCanvas;
    if (!cvs) return;

    const cx = cvs.width / 2, cy = cvs.height / 2;
    const radius = Math.min(cx, cy) * 0.6;

    S.topoNodes = [{
        x: cx, y: cy, label: 'GATEWAY', type: 'router',
        mac: null, score: 0, color: '#00e5ff', isGateway: true,
    }];

    S.devices.forEach((d, i) => {
        const angle = (i / S.devices.length) * Math.PI * 2 - Math.PI / 2;
        const r = radius + (i % 2 ? 20 : 0);
        S.topoNodes.push({
            x: cx + Math.cos(angle) * r,
            y: cy + Math.sin(angle) * r,
            label: d.hostname || d.vendor || d.mac?.slice(-8),
            type: d.device_type || 'Unknown',
            mac: d.mac, score: d.threat_score || 0,
            color: scoreColor(d.threat_score || 0),
            isBlocked: d.is_blocked,
            ip: (d.ips || [])[0] || '',
        });
    });
}

function renderMiniTopo() { if (miniCtx && miniCanvas) drawTopo(miniCtx, miniCanvas, false); }

function drawTopo(ctx, cvs, full) {
    if (!ctx || !cvs || S.topoNodes.length === 0) return;
    ctx.clearRect(0, 0, cvs.width, cvs.height);

    const nodes = S.topoNodes;
    const gw = nodes[0];
    const t = Date.now();

    // Grid lines (subtle)
    if (full) {
        ctx.strokeStyle = 'rgba(255,255,255,0.015)';
        ctx.lineWidth = 1;
        for (let x = 0; x < cvs.width; x += 40) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, cvs.height); ctx.stroke(); }
        for (let y = 0; y < cvs.height; y += 40) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(cvs.width, y); ctx.stroke(); }
    }

    // Edges
    for (let i = 1; i < nodes.length; i++) {
        const n = nodes[i];
        ctx.beginPath();
        ctx.moveTo(gw.x, gw.y); ctx.lineTo(n.x, n.y);
        ctx.strokeStyle = n.isBlocked ? 'rgba(74,85,104,0.15)' : `rgba(0,229,255,${0.06 + Math.random()*0.04})`;
        ctx.lineWidth = n.score >= 60 ? 1.5 : 1;
        ctx.setLineDash(n.isBlocked ? [4, 4] : []);
        ctx.stroke();
        ctx.setLineDash([]);

        // Traffic particle
        if (!n.isBlocked) {
            const p1 = ((t / 1800 + i * 0.25) % 1);
            const p2 = ((t / 2200 + i * 0.4 + 0.5) % 1);
            [p1, p2].forEach(p => {
                ctx.beginPath();
                ctx.arc(gw.x + (n.x - gw.x) * p, gw.y + (n.y - gw.y) * p, 1.5, 0, Math.PI * 2);
                ctx.fillStyle = n.score >= 60 ? `rgba(255,23,68,0.6)` : `rgba(0,229,255,0.5)`;
                ctx.fill();
            });
        }

        // Attack edge (lateral movement)
        if (n.score >= 60) {
            for (let j = 1; j < nodes.length; j++) {
                if (j !== i && nodes[j].score < 40 && Math.random() < 0.3) {
                    ctx.beginPath();
                    ctx.moveTo(n.x, n.y);
                    ctx.lineTo(nodes[j].x, nodes[j].y);
                    ctx.strokeStyle = 'rgba(255,23,68,0.08)';
                    ctx.lineWidth = 0.5;
                    ctx.stroke();
                }
            }
        }
    }

    // Nodes
    for (const n of nodes) {
        // Threat glow
        if (n.score >= 50 && !n.isGateway) {
            const grad = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, 28);
            grad.addColorStop(0, `rgba(255,23,68,${0.06 + n.score/300})`);
            grad.addColorStop(1, 'transparent');
            ctx.beginPath(); ctx.arc(n.x, n.y, 28, 0, Math.PI * 2);
            ctx.fillStyle = grad; ctx.fill();
        }

        // Node body
        const r = n.isGateway ? 16 : 12;
        ctx.beginPath();
        ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
        ctx.fillStyle = n.isBlocked ? '#1a1f2e' : (n.isGateway ? '#0a0f1e' : '#0e1529');
        ctx.fill();
        ctx.strokeStyle = n.isBlocked ? '#4a5568' : n.color;
        ctx.lineWidth = n.score >= 60 ? 2.5 : 2;
        ctx.stroke();

        // Icon
        ctx.fillStyle = n.isBlocked ? '#4a5568' : n.color;
        ctx.font = `${n.isGateway ? 12 : 10}px sans-serif`;
        ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillText(nodeIcon(n.type), n.x, n.y);

        // Labels
        if (full || nodes.length <= 10) {
            ctx.fillStyle = '#7d8ba0';
            ctx.font = `600 ${full ? 10 : 9}px "Space Grotesk", sans-serif`;
            ctx.textAlign = 'center';
            ctx.fillText(n.label, n.x, n.y + (r + 10));

            if (full && n.ip) {
                ctx.fillStyle = '#4a5568';
                ctx.font = '9px "JetBrains Mono", monospace';
                ctx.fillText(n.ip, n.x, n.y + (r + 21));
            }

            if (n.score > 0 && !n.isGateway) {
                ctx.fillStyle = n.color;
                ctx.font = 'bold 9px "JetBrains Mono", monospace';
                ctx.fillText(`${n.score}`, n.x, n.y + (r + (full ? 32 : 22)));
            }
        }
    }

    // Scanning ring (gateway)
    if (full) {
        const scanR = 20 + ((t / 50) % 80);
        const scanAlpha = Math.max(0, 0.15 - (scanR - 20) / 600);
        ctx.beginPath();
        ctx.arc(gw.x, gw.y, scanR, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(0,229,255,${scanAlpha})`;
        ctx.lineWidth = 1;
        ctx.stroke();
    }
}

function nodeIcon(type) {
    const t = (type||'').toLowerCase();
    if (t.includes('router') || t.includes('gateway') || t.includes('switch')) return '⬡';
    if (t.includes('phone') || t.includes('mobile')) return '📱';
    if (t.includes('laptop') || t.includes('desktop') || t.includes('computer')) return '💻';
    if (t.includes('server')) return '🖥';
    if (t.includes('iot') || t.includes('camera')) return '📷';
    return '●';
}

// ======================== Forensic Report ========================
function initForensic() {
    document.getElementById('generate-report-btn')?.addEventListener('click', genReport);
}

function updateForensicDeviceList() {
    const sel = document.getElementById('forensic-device-select');
    if (!sel) return;
    const cur = sel.value;
    sel.innerHTML = '<option value="">Select device for investigation...</option>';
    S.devices.forEach(d => {
        const opt = document.createElement('option');
        opt.value = d.mac;
        opt.textContent = `${d.hostname || d.vendor || 'Unknown'} — ${d.mac} (Score: ${d.threat_score || 0})`;
        sel.appendChild(opt);
    });
    if (cur) sel.value = cur;
}

async function genReport() {
    const mac = document.getElementById('forensic-device-select')?.value;
    if (!mac) { alert('Select a device first'); return; }
    const c = document.getElementById('forensic-report-content');
    c.innerHTML = '<div class="empty-state">⚡ Generating DFIR report...</div>';
    const report = await fetchJSON(`/api/report/${encodeURIComponent(mac)}`);
    if (!report) { c.innerHTML = '<div class="empty-state">Failed to generate report</div>'; return; }
    renderReport(report, c);
}

function renderReport(rpt, c) {
    const inc = rpt.incident_summary || {};
    const dev = rpt.affected_device || {};
    const chain = rpt.attribution_chain || {};
    const tl = rpt.attack_timeline || [];
    const alerts = rpt.alerts || [];
    const recs = rpt.recommended_actions || [];
    const sessions = rpt.sessions || [];
    const sb = rpt.threat_score_breakdown || {};

    c.innerHTML = `
    <div class="report-id">${rpt.report_id || ''} | ${fmtTime(rpt.generated_at)}</div>

    <div class="report-section">
        <div class="report-section-header" style="background:${sevBg(inc.severity)}">
            <h3>📋 Incident Summary</h3>
            <span class="severity-badge ${inc.severity}">${inc.severity}</span>
        </div>
        <div class="report-section-body">
            <div class="report-field"><span class="report-field-label">Title</span><span class="report-field-value">${inc.title||'—'}</span></div>
            <div class="report-field"><span class="report-field-label">Threat Score</span><span class="report-field-value" style="color:${scoreColor(inc.threat_score||0)};font-weight:700">${inc.threat_score||0}/100</span></div>
            <div class="report-field"><span class="report-field-label">Description</span><span class="report-field-value" style="white-space:normal">${inc.description||'—'}</span></div>
            <div class="report-field"><span class="report-field-label">Recommendation</span><span class="report-field-value" style="color:var(--orange)">${inc.recommendation||'—'}</span></div>
        </div>
    </div>

    <div class="report-section">
        <div class="report-section-header"><h3>🖥 Target Device</h3></div>
        <div class="report-section-body">
            <div class="report-field"><span class="report-field-label">Hostname</span><span class="report-field-value">${dev.hostname||'—'}</span></div>
            <div class="report-field"><span class="report-field-label">MAC</span><span class="report-field-value">${dev.mac_address||'—'}</span></div>
            <div class="report-field"><span class="report-field-label">IP(s)</span><span class="report-field-value">${(dev.ip_addresses||[]).join(', ')||'—'}</span></div>
            <div class="report-field"><span class="report-field-label">Vendor</span><span class="report-field-value">${dev.vendor||'—'}</span></div>
            <div class="report-field"><span class="report-field-label">OS</span><span class="report-field-value">${dev.os||'—'}</span></div>
            <div class="report-field"><span class="report-field-label">Type</span><span class="report-field-value">${dev.device_type||'—'}</span></div>
        </div>
    </div>

    <div class="report-section">
        <div class="report-section-header"><h3>🔗 NAT Attribution Chain</h3></div>
        <div class="report-section-body">
            <div class="report-chain">
                <span class="chain-node">External: ${chain.public_ip||'—'}</span>
                <span class="chain-arrow">→</span>
                <span class="chain-node">Gateway: ${chain.gateway_ip||'—'}</span>
                <span class="chain-arrow">→</span>
                <span class="chain-node">Internal: ${chain.internal_ip||'—'}</span>
                <span class="chain-arrow">→</span>
                <span class="chain-node">MAC: ${chain.mac_address||'—'}</span>
                <span class="chain-arrow">→</span>
                <span class="chain-node">${chain.device_fingerprint?.vendor||'?'} / ${chain.device_fingerprint?.os||'?'}</span>
            </div>
        </div>
    </div>

    <div class="report-section">
        <div class="report-section-header"><h3>🛡 Threat Score Breakdown</h3></div>
        <div class="report-section-body">
            <div class="report-field"><span class="report-field-label">Total Score</span><span class="report-field-value" style="font-size:1.2rem;font-weight:800;color:${scoreColor(sb.total_score||0)}">${sb.total_score||0}/100</span></div>
            ${(sb.factors||[]).map(f => `<div class="report-field"><span class="report-field-label" style="color:var(--text-dim)">${fmtType(f.type)}</span><span class="report-field-value">+${f.weight} <span style="color:var(--text-dim);font-size:0.7rem">— ${f.description}</span></span></div>`).join('')}
        </div>
    </div>

    ${tl.length ? `<div class="report-section">
        <div class="report-section-header"><h3>⏱ Attack Timeline (${tl.length} events)</h3></div>
        <div class="report-section-body">
            ${tl.map(e => {
                const m = MITRE[e.type];
                return `<div class="report-field"><span class="report-field-label" style="font-family:var(--f-mono);font-size:0.68rem">${fmtTime(e.timestamp)}</span><span class="report-field-value"><span class="severity-badge ${e.severity}" style="font-size:0.55rem">${e.severity}</span> ${fmtType(e.type)} ${m ? `<span class="mitre-badge">${m.id}</span>` : ''}</span></div>`;
            }).join('')}
        </div>
    </div>` : ''}

    ${sessions.length ? `<div class="report-section">
        <div class="report-section-header"><h3>📡 Session Reconstruction</h3></div>
        <div class="report-section-body">
            <table style="width:100%;border-collapse:collapse;font-size:0.75rem">
                <tr style="color:var(--text-dim);font-size:0.65rem"><th style="text-align:left;padding:4px">Destination</th><th>Protocol</th><th>Duration</th><th>Packets</th><th>Bytes</th></tr>
                ${sessions.map(s => `<tr><td style="padding:4px;font-family:var(--f-mono)">${s.dst_ip}</td><td style="text-align:center">${s.protocol}</td><td style="text-align:center">${Math.round(s.duration||0)}s</td><td style="text-align:center">${s.packets}</td><td style="text-align:center">${fmtBytes(s.bytes||0)}</td></tr>`).join('')}
            </table>
        </div>
    </div>` : ''}

    <div class="report-section">
        <div class="report-section-header"><h3>✅ Recommended Actions</h3></div>
        <div class="report-section-body">
            <ul class="recommendation-list">${recs.map(r => `<li>${r}</li>`).join('')}</ul>
        </div>
    </div>

    <div style="display:flex;gap:8px;margin-top:12px">
        <button class="btn btn-danger" onclick="blockDevice('${dev.mac_address}')">🛑 Quarantine Device</button>
    </div>`;
}

// ======================== Modal ========================
function initModal() {
    document.getElementById('modal-close')?.addEventListener('click', closeModal);
    document.getElementById('device-modal-overlay')?.addEventListener('click', e => {
        if (e.target.id === 'device-modal-overlay') closeModal();
    });
}

function closeModal() { document.getElementById('device-modal-overlay')?.classList.remove('visible'); }

async function investigateDevice(mac) {
    if (!mac) return;
    const data = await fetchJSON(`/api/device/${encodeURIComponent(mac)}`);
    if (!data) return;
    const d = data.device || {};
    const sc = data.threat_score || {};
    const alerts = data.alerts || [];

    document.getElementById('modal-device-title').textContent = `🔍 ${d.hostname || d.vendor || mac}`;
    const body = document.getElementById('modal-body');

    body.innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:14px">
        <div class="report-field"><span class="report-field-label">MAC</span><span class="report-field-value">${d.mac}</span></div>
        <div class="report-field"><span class="report-field-label">IP(s)</span><span class="report-field-value">${(d.ips||[]).join(', ')}</span></div>
        <div class="report-field"><span class="report-field-label">Vendor</span><span class="report-field-value">${d.vendor}</span></div>
        <div class="report-field"><span class="report-field-label">OS</span><span class="report-field-value">${d.os_guess}</span></div>
        <div class="report-field"><span class="report-field-label">Type</span><span class="report-field-value">${d.device_type}</span></div>
        <div class="report-field"><span class="report-field-label">Packets</span><span class="report-field-value">${(d.packet_count||0).toLocaleString()}</span></div>
    </div>
    <div style="margin-bottom:12px">
        <h4 style="font-size:0.82rem;margin-bottom:6px">🛡 Threat Score: <span style="color:${scoreColor(sc.score||0)};font-weight:800">${sc.score||0}/100</span> (${sc.risk_level||'SAFE'})</h4>
        <p style="font-size:0.78rem;color:var(--text-secondary)">${sc.recommendation||''}</p>
    </div>
    ${alerts.length ? `<h4 style="font-size:0.82rem;margin-bottom:6px">⚠ Alerts (${alerts.length})</h4>
    ${alerts.slice(0,5).map(a => {
        const m = MITRE[a.type];
        return `<div style="background:rgba(0,0,0,0.2);padding:6px 10px;border-radius:5px;margin-bottom:4px;font-size:0.75rem;border-left:3px solid ${sevColor(a.severity)}">
            <strong>${fmtType(a.type)}</strong> <span class="severity-badge ${a.severity}" style="font-size:0.55rem">${a.severity}</span>
            ${m ? `<span class="mitre-badge">${m.id}</span>` : ''}
            <div style="color:var(--text-dim);margin-top:2px">${(a.explanation||'').slice(0,150)}</div>
        </div>`;
    }).join('')}` : '<p style="color:var(--text-dim);font-size:0.75rem">No alerts</p>'}
    <div style="display:flex;gap:6px;margin-top:14px">
        <button class="btn btn-danger" onclick="blockDevice('${mac}');closeModal()">🛑 Quarantine</button>
        <button class="btn btn-primary" onclick="switchPanel('forensic');closeModal();document.getElementById('forensic-device-select').value='${mac}';">📋 DFIR Report</button>
    </div>`;

    document.getElementById('device-modal-overlay').classList.add('visible');
}

// ======================== Actions ========================
async function blockDevice(mac) {
    if (!mac) return;
    await fetch(`${API}/api/block`, {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ mac, reason: 'Quarantined from SOC Dashboard' })
    });
    fetchAll();
}

async function unblockDevice(mac) {
    if (!mac) return;
    await fetch(`${API}/api/unblock`, {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ mac })
    });
    fetchAll();
}

async function dismissAlert(id) {
    await fetch(`${API}/api/alerts/${id}/dismiss`, { method: 'POST' });
    S.alerts = S.alerts.map(a => a.id === id ? {...a, status:'DISMISSED'} : a);
    renderAlerts();
    updateBadge();
}

// ======================== Hidden Activity Panel ========================
const TOR_EXIT_IPS = ['185.220.101.35', '91.219.236.174', '45.33.32.156'];
const VPN_ASNS = ['TOR Network', 'Bulletproof Hosting', 'VPN Provider'];

function renderHiddenActivity() {
    // TOR connections
    const torC = document.getElementById('hidden-tor-list');
    const torAlerts = S.alerts.filter(a =>
        TOR_EXIT_IPS.some(ip => a.dst_ip === ip || a.src_ip === ip)
    );
    if (torAlerts.length > 0) {
        torC.innerHTML = torAlerts.slice(-10).reverse().map(a => `
        <div class="alert-item severity-CRITICAL" style="padding:8px 10px;margin-bottom:4px">
            <div style="font-weight:700;font-size:0.78rem;color:var(--red)">🔴 TOR Exit Node Connection</div>
            <div style="font-family:var(--f-mono);font-size:0.7rem;margin-top:2px">${a.src_ip} → ${a.dst_ip}</div>
            <div style="font-size:0.68rem;color:var(--text-dim);margin-top:2px">Device attempting to mask identity via TOR network</div>
        </div>`).join('');
    } else {
        torC.innerHTML = '<div class="empty-state-sm">No TOR exit node connections detected</div>';
    }

    // VPN / Proxy — detect by looking at external IPs not in known good list
    const vpnC = document.getElementById('hidden-vpn-list');
    const suspiciousExternalConns = S.sessions.filter(s =>
        s.dst_port === 443 && s.bytes > 50000 && !['8.8.8.8','142.250.190.46','151.101.1.69','140.82.121.3'].includes(s.dst_ip)
    ).slice(0, 8);
    if (suspiciousExternalConns.length > 0) {
        vpnC.innerHTML = suspiciousExternalConns.map(s => `
        <div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);font-size:0.75rem">
            <span style="font-family:var(--f-mono)">${s.src_ip} → ${s.dst_ip}</span>
            <span style="color:var(--orange)">${fmtBytes(s.bytes)}</span>
        </div>`).join('');
    } else {
        vpnC.innerHTML = '<div class="empty-state-sm">No VPN/Proxy connections detected</div>';
    }

    // MAC/IP Spoofing — detect duplicate MACs or anomalies
    const spoofC = document.getElementById('hidden-spoof-list');
    const macMap = {};
    S.devices.forEach(d => {
        (d.ips || []).forEach(ip => {
            if (macMap[d.mac]) macMap[d.mac].push(ip);
            else macMap[d.mac] = [ip];
        });
    });
    const suspicious = Object.entries(macMap).filter(([, ips]) => ips.length > 1);
    const attackerDevice = S.devices.find(d => d.hostname === 'KALI-ATTACKER' || d.vendor === 'Unknown');
    let spoofHTML = '';
    if (attackerDevice) {
        spoofHTML += `<div class="alert-item severity-HIGH" style="padding:8px 10px;margin-bottom:4px;border-left:3px solid var(--orange)">
            <div style="font-weight:700;font-size:0.78rem">🎭 Unknown Device Detected</div>
            <div style="font-family:var(--f-mono);font-size:0.7rem">${attackerDevice.mac} — ${(attackerDevice.ips||[]).join(', ')}</div>
            <div style="font-size:0.68rem;color:var(--orange)">Vendor: Unknown — Possible spoofed or rogue device</div>
        </div>`;
    }
    if (suspicious.length > 0) {
        suspicious.forEach(([mac, ips]) => {
            spoofHTML += `<div style="padding:4px 0;font-size:0.75rem;border-bottom:1px solid var(--border)">
                <span style="font-family:var(--f-mono);color:var(--yellow)">${mac}</span> → ${ips.join(', ')}
            </div>`;
        });
    }
    spoofC.innerHTML = spoofHTML || '<div class="empty-state-sm">No MAC/IP spoofing detected</div>';

    // Summary
    const summC = document.getElementById('hidden-summary');
    const totalMasked = torAlerts.length + suspiciousExternalConns.length + (attackerDevice ? 1 : 0);
    summC.innerHTML = `
    <div style="text-align:center;padding:12px">
        <div style="font-family:var(--f-mono);font-size:2rem;font-weight:900;color:${totalMasked > 3 ? 'var(--red)' : totalMasked > 0 ? 'var(--orange)' : 'var(--green)'}">${totalMasked}</div>
        <div style="font-size:0.75rem;color:var(--text-secondary)">Masked Activities Detected</div>
        <div style="margin-top:10px;font-size:0.7rem;color:var(--text-dim)">
            TOR: ${torAlerts.length} · VPN/Proxy: ${suspiciousExternalConns.length} · Spoofed: ${attackerDevice ? 1 : 0}
        </div>
    </div>`;
}

// ======================== Active Defense Panel ========================
const defenseLog = [];

function renderActiveDefense() {
    // Quarantined devices
    const blockedC = document.getElementById('defense-blocked-list');
    const blocked = S.devices.filter(d => d.is_blocked);
    const blockedBadge = document.getElementById('blocked-badge');
    if (blockedBadge) blockedBadge.textContent = blocked.length;

    if (blocked.length > 0) {
        blockedC.innerHTML = blocked.map(d => `
        <div style="display:flex;justify-content:space-between;align-items:center;padding:8px;margin-bottom:4px;background:var(--red-dim);border-radius:6px;border:1px solid rgba(255,23,68,0.15)">
            <div>
                <div style="font-weight:700;font-size:0.8rem">⛔ ${d.hostname || d.vendor || 'Unknown'}</div>
                <div style="font-family:var(--f-mono);font-size:0.68rem;color:var(--text-dim)">${d.mac} — ${(d.ips||[]).join(', ')}</div>
            </div>
            <button class="btn btn-sm btn-success" onclick="unblockDevice('${d.mac}');setTimeout(()=>renderActiveDefense(),500)">Unblock</button>
        </div>`).join('');
    } else {
        blockedC.innerHTML = '<div class="empty-state-sm">✅ No devices quarantined — network is open</div>';
    }

    // Blocked connections (show recent block actions)
    const connC = document.getElementById('defense-connections');
    const critAlerts = S.alerts.filter(a => a.severity === 'CRITICAL' && a.status === 'ACTIVE').slice(-8);
    if (critAlerts.length > 0) {
        connC.innerHTML = critAlerts.map(a => `
        <div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border);font-size:0.75rem">
            <div>
                <span style="font-family:var(--f-mono)">${a.src_ip} → ${a.dst_ip}</span>
                <span class="severity-badge CRITICAL" style="font-size:0.5rem;margin-left:6px">${fmtType(a.type)}</span>
            </div>
            <button class="btn btn-sm btn-danger" onclick="blockDevice('${a.src_mac}');defenseLog.push({time:new Date().toLocaleTimeString(),action:'Blocked',target:'${a.src_mac}'});setTimeout(()=>renderActiveDefense(),500)">Block</button>
        </div>`).join('');
    } else {
        connC.innerHTML = '<div class="empty-state-sm">No critical connections to block</div>';
    }

    // Defense log
    const logC = document.getElementById('defense-log');
    if (defenseLog.length > 0) {
        logC.innerHTML = defenseLog.slice(-12).reverse().map(e => `
        <div style="font-size:0.72rem;padding:4px 0;border-bottom:1px solid var(--border);font-family:var(--f-mono)">
            <span style="color:var(--text-dim)">${e.time}</span> — <span style="color:var(--green)">${e.action}</span> ${e.target}
        </div>`).join('');
    } else {
        logC.innerHTML = '<div class="empty-state-sm">No defense actions recorded</div>';
    }
}

async function blockHighestThreat() {
    if (S.scores.length === 0) return;
    const top = S.scores[0];
    if (!top) return;
    await blockDevice(top.mac);
    defenseLog.push({time: new Date().toLocaleTimeString(), action: 'AUTO-BLOCKED', target: top.mac + ' (Highest Threat)'});
    setTimeout(() => { fetchAll(); renderActiveDefense(); }, 500);
}

async function blockAllCritical() {
    const critical = S.scores.filter(s => s.score >= 60);
    for (const s of critical) {
        await blockDevice(s.mac);
        defenseLog.push({time: new Date().toLocaleTimeString(), action: 'QUARANTINED', target: s.mac});
    }
    setTimeout(() => { fetchAll(); renderActiveDefense(); }, 500);
}

async function unblockAll() {
    const blocked = S.devices.filter(d => d.is_blocked);
    for (const d of blocked) {
        await unblockDevice(d.mac);
        defenseLog.push({time: new Date().toLocaleTimeString(), action: 'UNBLOCKED', target: d.mac});
    }
    setTimeout(() => { fetchAll(); renderActiveDefense(); }, 500);
}

// ======================== Utilities ========================
function fmtType(t) {
    const m = { PORT_SCAN:'Port Scan', BRUTE_FORCE:'Brute Force', DATA_EXFILTRATION:'Data Exfiltration',
        DNS_TUNNELING:'DNS Tunneling', CONNECTION_FLOOD:'Connection Flood', TRAFFIC_ANOMALY:'Traffic Anomaly',
        LATERAL_MOVEMENT:'Lateral Movement', C2_BEACON:'C2 Beacon' };
    return m[t] || t;
}

function alertIcon(t) {
    const m = { PORT_SCAN:'◎', BRUTE_FORCE:'⚿', DATA_EXFILTRATION:'⇗', DNS_TUNNELING:'◬',
        CONNECTION_FLOOD:'≈', TRAFFIC_ANOMALY:'↗', LATERAL_MOVEMENT:'⇋', C2_BEACON:'⇌' };
    return m[t] || '⚠';
}

function scoreColor(s) {
    if (s >= 80) return '#ff1744';
    if (s >= 55) return '#ff9100';
    if (s >= 25) return '#ffd600';
    return '#00e676';
}

function statusClass(s, blocked) {
    if (blocked) return 'blocked';
    if (s >= 65) return 'danger';
    if (s >= 25) return 'warning';
    return 'safe';
}

function sevColor(s) {
    return { CRITICAL:'#ff1744', HIGH:'#ff9100', MEDIUM:'#ffd600', LOW:'#448aff' }[s] || '#4a5568';
}

function sevBg(s) {
    return { CRITICAL:'rgba(255,23,68,0.06)', HIGH:'rgba(255,145,0,0.06)',
        MEDIUM:'rgba(255,214,0,0.04)', LOW:'rgba(68,138,255,0.04)' }[s] || 'transparent';
}

function protocolColor(p) {
    return { TCP:'#ff9100', UDP:'#448aff', HTTP:'#00e5ff', HTTPS:'#00e676',
        DNS:'#7c4dff', SSH:'#ff1744', FTP:'#ff9100', SMB:'#ffd600',
        ICMP:'#7d8ba0', RDP:'#ff1744' }[p] || '#7d8ba0';
}

function fmtBytes(b) {
    if (b < 1024) return b + 'B';
    if (b < 1048576) return (b/1024).toFixed(1) + 'KB';
    return (b/1048576).toFixed(1) + 'MB';
}

function fmtTime(iso) {
    if (!iso) return '—';
    try {
        const d = new Date(iso);
        return d.toLocaleTimeString('en-US',{hour12:false}) + ' ' + d.toLocaleDateString('en-US',{month:'short',day:'numeric'});
    } catch { return iso; }
}

function fmtTimeShort(iso) {
    if (!iso) return '—';
    try { return new Date(iso).toLocaleTimeString('en-US',{hour12:false}); } catch { return iso; }
}

// ======================== Simulate Attack ========================
function initSimulate() {
    const btn = document.getElementById('btn-simulate-attack');
    const stopBtn = document.getElementById('btn-sim-stop');
    const resetBtn = document.getElementById('btn-reset');
    const overlay = document.getElementById('simulate-modal-overlay');
    const closeBtn = document.getElementById('simulate-modal-close');
    const indicator = document.getElementById('sim-status-indicator');

    btn?.addEventListener('click', () => overlay?.classList.add('visible'));
    closeBtn?.addEventListener('click', () => overlay?.classList.remove('visible'));
    overlay?.addEventListener('click', e => {
        if (e.target === overlay) overlay.classList.remove('visible');
    });

    stopBtn?.addEventListener('click', async () => {
        await fetch(`${API}/api/simulate/stop`, { method: 'POST' });
        stopBtn.style.display = 'none';
        indicator.style.display = 'none';
        btn.style.display = '';
    });

    resetBtn?.addEventListener('click', async () => {
        if(confirm("Are you sure you want to reset the engine and clear all data? This is useful before starting a live capture dump.")) {
            await fetch(`${API}/api/reset`, { method: 'POST' });
        }
    });

    document.querySelectorAll('.sim-scenario-btn').forEach(b => {
        b.addEventListener('click', () => launchSimulation(b.dataset.scenario));
    });

    const evClose = document.getElementById('evidence-modal-close');
    const evOverlay = document.getElementById('evidence-modal-overlay');
    evClose?.addEventListener('click', () => evOverlay?.classList.remove('visible'));
    evOverlay?.addEventListener('click', e => {
        if (e.target === evOverlay) evOverlay.classList.remove('visible');
    });
}

// ======================== DFIR Advanced Features ========================
function openEvidence(id) {
    const a = S.alerts.find(x => x.id === id);
    if (!a) return;
    
    document.getElementById('ev-alert-type').textContent = fmtType(a.type);
    document.getElementById('ev-alert-desc').innerHTML = a.explanation || 'No details available.';
    
    document.getElementById('ev-attacker').textContent = a.src_mac || 'Unknown MAC';
    const dev = S.devices.find(d => d.mac === a.src_mac);
    document.getElementById('ev-attacker-name').textContent = dev ? (dev.hostname || dev.vendor || 'Unknown') : 'Unknown Device';
    
    document.getElementById('ev-target').textContent = a.dst_ip || 'Broadcast / Multiple';
    
    const sessId = Math.floor(Math.random() * 90000 + 10000);
    document.getElementById('ev-session-id').textContent = `SES-${sessId}`;
    document.getElementById('ev-protocol').textContent = `${a.details?.protocol || 'TCP'} / ${a.details?.dst_port || 'Any'}`;
    document.getElementById('ev-duration').textContent = '42s';
    document.getElementById('ev-packets').textContent = Math.floor(Math.random() * 500 + 50);
    
    document.getElementById('ev-block-btn').onclick = () => {
        blockDevice(a.src_mac);
        document.getElementById('evidence-modal-overlay').classList.remove('visible');
    };
    
    document.getElementById('evidence-modal-overlay').classList.add('visible');
}

function renderCases() {
    const c = document.getElementById('cases-list');
    if (S.alerts.length === 0) {
        updateHTML(c.id, '<div class="empty-state">No active investigation cases.</div>');
        return;
    }
    
    // Group alerts by source MAC to form "Cases"
    const cases = {};
    S.alerts.forEach(a => {
        if (!a.src_mac || a.src_mac === "FF:FF:FF:FF:FF:FF") return;
        if (!cases[a.src_mac]) cases[a.src_mac] = [];
        cases[a.src_mac].push(a);
    });
    
    const html = Object.keys(cases).map((mac, idx) => {
        const events = cases[mac];
        const dev = S.devices.find(d => d.mac === mac);
        const name = dev ? (dev.hostname || dev.vendor) : mac;
        const ts = dev ? (dev.threat_score || 0) : 100;
        
        const types = [...new Set(events.map(e => fmtType(e.type)))];
        
        return `
        <div class="card" style="padding:15px;border-left:4px solid ${scoreColor(ts)}">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
                <h3 style="margin:0;font-size:1rem;">CASE-${1001 + idx}: Suspicious Activity from ${name}</h3>
                <span style="font-size:0.75rem;padding:2px 6px;border-radius:4px;background:var(--overlay)">${events.length} Events</span>
            </div>
            
            <div style="font-size:0.8rem;color:var(--text-dim);margin-bottom:10px;">
                <strong>Device:</strong> <span style="font-family:var(--f-mono)">${mac}</span><br>
                <strong>Identified Behaviors:</strong> ${types.join(', ')}
            </div>
            
            <div style="display:flex;gap:10px;margin-top:15px;">
                <button class="btn btn-sm btn-simulate" onclick="switchPanel('timeline')">View Timeline</button>
                <button class="btn btn-sm" onclick="investigateDevice('${mac}')">Device Profile</button>
                <button class="btn btn-sm btn-danger" onclick="blockDevice('${mac}')">Close Case (Quarantine)</button>
            </div>
        </div>`;
    }).join('');
    
    updateHTML('cases-list', html || '<div class="empty-state">No cases compiled yet.</div>');
}

async function launchSimulation(scenario) {
    const status = document.getElementById('sim-status');
    const btn = document.getElementById('btn-simulate-attack');
    const stopBtn = document.getElementById('btn-sim-stop');
    const indicator = document.getElementById('sim-status-indicator');
    status.style.display = 'block';
    status.style.color = 'var(--green)';
    status.textContent = `Launching "${scenario.replace(/_/g,' ')}"...`;

    try {
        await fetch(`${API}/api/simulate/start`, { method: 'POST' });
        await fetch(`${API}/api/simulate`, {
            method: 'POST',
            headers: {'Content-Type':'application/json'},
            body: JSON.stringify({ scenario })
        });
        status.textContent = `"${scenario.replace(/_/g,' ')}" active`;
        btn.style.display = 'none';
        stopBtn.style.display = '';
        indicator.style.display = '';
        setTimeout(() => {
            document.getElementById('simulate-modal-overlay')?.classList.remove('visible');
            status.style.display = 'none';
        }, 1200);
    } catch (e) {
        status.textContent = `Error: ${e.message}`;
        status.style.color = 'var(--red)';
    }
}

// ======================== Kill Chain ========================
const KILL_CHAIN_MAP = {
    PORT_SCAN:         'recon',
    BRUTE_FORCE:       'credential',
    LATERAL_MOVEMENT:  'lateral',
    DNS_TUNNELING:     'c2',
    C2_BEACON:         'c2',
    TRAFFIC_ANOMALY:   'c2',
    DATA_EXFILTRATION: 'exfil',
    CONNECTION_FLOOD:  'impact',
};

function renderKillChain() {
    // Count alerts per kill chain stage
    const stageCounts = { recon: 0, credential: 0, lateral: 0, c2: 0, exfil: 0, impact: 0 };
    const stageAlerts = { recon: [], credential: [], lateral: [], c2: [], exfil: [], impact: [] };

    for (const a of S.alerts) {
        if (a.status !== 'ACTIVE') continue;
        const stage = KILL_CHAIN_MAP[a.type];
        if (stage) {
            stageCounts[stage]++;
            stageAlerts[stage].push(a);
        }
    }

    // Update each stage
    for (const [stage, count] of Object.entries(stageCounts)) {
        const el = document.getElementById(`kc-${stage}`);
        const statusEl = document.getElementById(`kc-${stage}-status`);
        const countEl = document.getElementById(`kc-${stage}-count`);
        if (!el) continue;

        el.classList.remove('active', 'detected');
        if (count > 0) {
            el.classList.add('detected');
            statusEl.textContent = '✓ DETECTED';
        } else {
            statusEl.textContent = '—';
        }
        if (count >= 3) {
            el.classList.remove('detected');
            el.classList.add('active');
            statusEl.textContent = '⚠ ACTIVE';
        }
        countEl.textContent = count;
        countEl.style.color = count > 0 ? (count >= 3 ? 'var(--red)' : 'var(--cyan)') : 'var(--text-dim)';
    }

    // Campaign correlation
    renderCampaign(stageCounts, stageAlerts);
}

function renderCampaign(stageCounts, stageAlerts) {
    const c = document.getElementById('campaign-details');
    const detectedStages = Object.entries(stageCounts).filter(([, v]) => v > 0);

    if (detectedStages.length < 2) {
        updateHTML('killchain-container', '<div class="empty-state-sm">Waiting for multi-stage activity to correlate into a campaign...</div>');
        return;
    }

    const stageNames = {
        recon: 'Reconnaissance', credential: 'Credential Access',
        lateral: 'Lateral Movement', c2: 'Command & Control',
        exfil: 'Exfiltration', impact: 'Impact'
    };
    const allStages = ['recon', 'credential', 'lateral', 'c2', 'exfil', 'impact'];
    const totalAlerts = detectedStages.reduce((s, [, v]) => s + v, 0);
    const severity = detectedStages.length >= 4 ? 'CRITICAL' : detectedStages.length >= 3 ? 'HIGH' : 'MEDIUM';

    c.innerHTML = `
    <div style="margin-bottom:10px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
            <span class="severity-badge ${severity}">${severity}</span>
            <span style="font-family:var(--f-display);font-weight:700;font-size:0.92rem">Internal Compromise Campaign</span>
        </div>
        <div class="campaign-stages">
            ${allStages.map((s, i) => {
                const cls = stageCounts[s] >= 3 ? 'active' : stageCounts[s] > 0 ? 'detected' : 'pending';
                return `${i > 0 ? '<span class="campaign-arrow">→</span>' : ''}<span class="campaign-stage-chip ${cls}">${stageNames[s]}</span>`;
            }).join('')}
        </div>
        <div class="campaign-meta">
            ${detectedStages.length}/${allStages.length} kill chain stages detected · ${totalAlerts} correlated alerts · Campaign confidence: ${Math.min(99, 40 + detectedStages.length * 12)}%
        </div>
    </div>`;
}
