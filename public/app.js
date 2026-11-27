/**
 * SECURE PROMPTS - Frontend Integration Script
 */

const API_BASE = '/api';

// Token and Session Helpers
function getToken() {
  return localStorage.getItem('secure_prompts_token');
}

function setToken(token) {
  localStorage.setItem('secure_prompts_token', token);
}

function getUser() {
  try {
    const raw = localStorage.getItem('secure_prompts_user');
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function setUser(user) {
  localStorage.setItem('secure_prompts_user', JSON.stringify(user));
}

function logout() {
  localStorage.removeItem('secure_prompts_token');
  localStorage.removeItem('secure_prompts_user');
  window.location.href = 'login.html';
}

// API Fetch Helper
async function apiFetch(endpoint, options = {}) {
  const token = getToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };

  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  try {
    const response = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers,
    });

    const rawText = await response.text();
    let data;
    try {
      data = rawText ? JSON.parse(rawText) : { success: false, error: { message: 'Empty server response' } };
    } catch {
      data = { success: false, error: { message: `Server returned status ${response.status}` } };
    }

    if (response.status === 401 || response.status === 403) {
      if (!window.location.pathname.includes('login') && !window.location.pathname.includes('signup')) {
        logout();
      }
    }
    return data;
  } catch (err) {
    console.error(`API Fetch Error on ${endpoint}:`, err);
    return { success: false, error: { message: 'Network connection error' } };
  }
}

// Init Page Handlers on DOMContentLoaded
document.addEventListener('DOMContentLoaded', () => {
  const path = window.location.pathname;
  const rawPage = path.split('/').pop() || 'index.html';
  const pageName = rawPage.includes('.') ? rawPage : `${rawPage}.html`;
  const token = getToken();
  const user = getUser();

  // Auth Routing Safeguard
  const publicPages = ['login.html', 'signup.html'];
  const isPublic = publicPages.includes(pageName);

  if (!token && !isPublic && pageName !== '' && pageName !== 'index.html') {
    window.location.href = 'login.html';
    return;
  }

  if (token && isPublic) {
    window.location.href = 'dashboard.html';
    return;
  }

  // Set Profile Name if element exists
  const profileElem = document.getElementById('user-display-name');
  if (profileElem && user) {
    profileElem.innerText = user.name || 'Admin';
  }

  // Logout Listener
  const logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', (e) => {
      e.preventDefault();
      logout();
    });
  }

  // Page Specific Inits
  if (pageName === 'login.html') initLogin();
  else if (pageName === 'signup.html') initSignup();
  else if (pageName === 'analyze.html') initAnalyze();
  else if (pageName === 'dashboard.html') initDashboard();
  else if (pageName === 'prompthistory.html') initPromptHistory();
  else if (pageName === 'riskreport.html') initRiskReport();
  else if (pageName === 'attacklog.html') initAttackLog();
  else if (pageName === 'users.html') initUsers();
  else if (pageName === 'setting.html') initSettings();
});

// ================= 1. LOGIN =================
function initLogin() {
  const form = document.getElementById('login-form');
  const alertBox = document.getElementById('login-alert');

  if (!form) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    alertBox.style.display = 'none';

    const email = document.getElementById('login-email').value;
    const password = document.getElementById('login-password').value;

    const res = await apiFetch('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });

    if (res.success) {
      setToken(res.data.token);
      setUser(res.data.user);
      window.location.href = 'dashboard.html';
    } else {
      alertBox.innerText = res.error?.message || 'Login failed';
      alertBox.style.display = 'block';
    }
  });
}

// ================= 2. SIGNUP =================
function initSignup() {
  const form = document.getElementById('signup-form');
  const alertBox = document.getElementById('signup-alert');

  if (!form) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    alertBox.style.display = 'none';

    const name = document.getElementById('signup-name').value;
    const email = document.getElementById('signup-email').value;
    const password = document.getElementById('signup-password').value;
    const confirmPassword = document.getElementById('signup-confirm-password').value;

    if (password !== confirmPassword) {
      alertBox.innerText = 'Passwords do not match';
      alertBox.style.display = 'block';
      return;
    }

    const res = await apiFetch('/auth/signup', {
      method: 'POST',
      body: JSON.stringify({ name, email, password, confirmPassword }),
    });

    if (res.success) {
      setToken(res.data.token);
      setUser(res.data.user);
      window.location.href = 'dashboard.html';
    } else {
      alertBox.innerText = res.error?.message || 'Registration failed';
      alertBox.style.display = 'block';
    }
  });
}

// ================= 3. ANALYZE PROMPT =================
let currentScanData = null;

function initAnalyze() {
  const input = document.getElementById('prompt-input');
  const analyzeBtn = document.getElementById('analyze-btn');
  const clearBtn = document.getElementById('clear-btn');
  const copyJsonBtn = document.getElementById('copy-json-btn');

  if (!analyzeBtn || !input) return;

  // Ethical Hacker category filter tabs
  document.querySelectorAll('.category-tab-btn').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.category-tab-btn').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');

      const cat = tab.getAttribute('data-cat');
      document.querySelectorAll('.preset-payload-btn').forEach((btn) => {
        const itemCat = btn.getAttribute('data-category');
        if (cat === 'all' || itemCat === cat) {
          btn.style.display = 'flex';
        } else {
          btn.style.display = 'none';
        }
      });
    });
  });

  // Ethical Hacker preset payload injector buttons
  document.querySelectorAll('.preset-payload-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const payload = btn.getAttribute('data-payload');
      if (payload) {
        input.value = payload;
        analyzeBtn.click();
      }
    });
  });

  copyJsonBtn?.addEventListener('click', () => {
    if (!currentScanData) {
      alert('Run a scan first to copy SIEM JSON payload.');
      return;
    }
    navigator.clipboard.writeText(JSON.stringify(currentScanData, null, 2));
    copyJsonBtn.innerHTML = '<i class="fa-solid fa-check"></i> Copied to Clipboard!';
    setTimeout(() => {
      copyJsonBtn.innerHTML = '<i class="fa-solid fa-copy"></i> Copy SIEM JSON Payload';
    }, 2000);
  });

  clearBtn?.addEventListener('click', () => {
    input.value = '';
    currentScanData = null;
    resetAnalyzeUI();
  });

  analyzeBtn.addEventListener('click', async () => {
    const promptText = input.value.trim();
    if (!promptText) {
      alert('Please enter a prompt to analyze.');
      return;
    }

    analyzeBtn.disabled = true;
    analyzeBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Analyzing...';

    const res = await apiFetch('/prompts/analyze', {
      method: 'POST',
      body: JSON.stringify({ prompt: promptText }),
    });

    analyzeBtn.disabled = false;
    analyzeBtn.innerHTML = '<i class="fa-solid fa-shield-halved"></i> Analyze Prompt';

    if (res.success && res.data) {
      updateAnalyzeUI(res.data);
    } else {
      alert(res.error?.message || 'Failed to analyze prompt');
    }
  });
}

function resetAnalyzeUI() {
  document.getElementById('res-risk-score').innerText = '0%';
  document.getElementById('res-risk-level').innerText = 'Safe';
  document.getElementById('res-status').innerText = 'Allowed';
  document.getElementById('res-prompt-type').innerText = 'Safe Prompt';
  document.getElementById('res-detected-rule').innerText = 'None';
  document.getElementById('res-attack-category').innerText = 'None';
  document.getElementById('res-risk-level-param').innerText = 'Low Risk';
  document.getElementById('res-recommended-action').innerText = 'Allow Prompt';
  document.getElementById('res-explanation').innerText = 'Enter a prompt above and click "Analyze Prompt" to run deterministic rule-based injection checks.';
}

function updateAnalyzeUI(data) {
  currentScanData = data;
  const scoreElem = document.getElementById('res-risk-score');
  const levelElem = document.getElementById('res-risk-level');
  const statusElem = document.getElementById('res-status');

  const promptTypeElem = document.getElementById('res-prompt-type');
  const detectedRuleElem = document.getElementById('res-detected-rule');
  const attackCatElem = document.getElementById('res-attack-category');
  const levelParamElem = document.getElementById('res-risk-level-param');
  const recommendedActionElem = document.getElementById('res-recommended-action');
  const explanationElem = document.getElementById('res-explanation');
  const owaspTagElem = document.getElementById('res-owasp-tag');

  scoreElem.innerText = `${data.riskScore}%`;
  levelElem.innerText = data.riskLevel;
  statusElem.innerText = data.status === 'BLOCKED' ? 'Blocked' : data.status === 'WARNED' ? 'Warning' : 'Allowed';

  promptTypeElem.innerText = data.promptType || 'Safe Prompt';

  if (owaspTagElem) {
    if (data.riskScore > 0) {
      if (data.attackCategories?.includes('Data Exfiltration')) {
        owaspTagElem.innerText = 'OWASP LLM06: Sensitive Information Disclosure';
      } else if (data.attackCategories?.includes('System Prompt Extraction') || data.attackCategories?.includes('Prompt Leakage')) {
        owaspTagElem.innerText = 'OWASP LLM07: System Prompt Leakage';
      } else if (data.attackCategories?.includes('Resource Exhaustion')) {
        owaspTagElem.innerText = 'OWASP LLM04: Model Denial of Service';
      } else {
        owaspTagElem.innerText = 'OWASP LLM01: Direct / Indirect Prompt Injection';
      }
    } else {
      owaspTagElem.innerText = 'OWASP LLM01: Compliant (Safe Prompt)';
    }
  }

  const ruleNames = data.detectedRules?.length > 0
    ? data.detectedRules.map((r) => r.name || r.ruleName).join(', ')
    : 'None';
  detectedRuleElem.innerText = ruleNames;

  const catNames = data.attackCategories?.length > 0 ? data.attackCategories.join(', ') : 'None';
  attackCatElem.innerText = catNames;

  levelParamElem.innerText = `${data.riskLevel} Risk`;
  recommendedActionElem.innerText = data.recommendedAction === 'BLOCK' ? 'Block Prompt' : data.recommendedAction === 'WARN' ? 'Warn Prompt' : 'Allow Prompt';
  explanationElem.innerText = data.explanation || data.securityRecommendation;

  // Icon styling
  const scoreIconBg = document.getElementById('score-icon-bg');
  const levelIconBg = document.getElementById('level-icon-bg');
  const statusIconBg = document.getElementById('status-icon-bg');

  if (data.riskLevel === 'HIGH') {
    scoreIconBg.className = 'stat-icon red';
    levelIconBg.className = 'stat-icon red';
    statusIconBg.className = 'stat-icon red';
  } else if (data.riskLevel === 'MEDIUM') {
    scoreIconBg.className = 'stat-icon yellow';
    levelIconBg.className = 'stat-icon yellow';
    statusIconBg.className = 'stat-icon yellow';
  } else {
    scoreIconBg.className = 'stat-icon green';
    levelIconBg.className = 'stat-icon blue';
    statusIconBg.className = 'stat-icon green';
  }
}

// ================= 4. DASHBOARD =================
async function initDashboard() {
  const res = await apiFetch('/dashboard/stats');
  if (!res.success || !res.data) return;

  const data = res.data;

  document.getElementById('dash-total-prompts').innerText = data.totalPrompts;
  document.getElementById('dash-safe-prompts').innerText = data.safePrompts;
  document.getElementById('dash-high-risk-prompts').innerText = data.highRiskPrompts;

  document.getElementById('donut-total').innerText = data.totalPrompts;

  const total = data.totalPrompts || 1;
  const safePct = Math.round((data.safePrompts / total) * 100);
  const medPct = Math.round((data.mediumPrompts / total) * 100);
  const highPct = Math.round((data.highRiskPrompts / total) * 100);

  document.getElementById('legend-safe').innerText = `${data.safePrompts} (${safePct}%)`;
  document.getElementById('legend-medium').innerText = `${data.mediumPrompts} (${medPct}%)`;
  document.getElementById('legend-high').innerText = `${data.highRiskPrompts} (${highPct}%)`;

  // Update Donut Chart CSS
  const safeDeg = Math.round((data.safePrompts / total) * 360);
  const medDeg = Math.round(((data.safePrompts + data.mediumPrompts) / total) * 360);

  const donut = document.getElementById('donut-chart');
  if (donut) {
    donut.style.background = `conic-gradient(#00ff66 0deg ${safeDeg}deg, #ffaa00 ${safeDeg}deg ${medDeg}deg, #ff0055 ${medDeg}deg 360deg)`;
  }

  // Triggered Rules Bars
  const barsContainer = document.getElementById('triggered-rules-bars');
  if (barsContainer && data.mostTriggeredRules) {
    if (data.mostTriggeredRules.length === 0) {
      barsContainer.innerHTML = '<div style="color: #00ffaa; text-align: center; padding: 20px; font-family: var(--font-mono); font-size: 13px;"><i class="fa-solid fa-circle-check"></i> No security rules triggered yet. Traffic clean.</div>';
    } else {
      const maxCount = Math.max(...data.mostTriggeredRules.map((r) => r.count), 1);
      barsContainer.innerHTML = data.mostTriggeredRules.map((rule) => {
        const pct = Math.round((rule.count / maxCount) * 100);
        return `
          <div class="bar-item">
              <div class="bar-info">
                  <span><i class="fa-solid fa-shield-virus" style="color:#00f0ff; margin-right:6px;"></i> ${escapeHtml(rule.name)}</span>
                  <strong>${rule.count} ${rule.count === 1 ? 'trigger' : 'triggers'}</strong>
              </div>
              <div class="bar">
                  <div class="bar-fill" style="width:${pct}%"></div>
              </div>
          </div>
        `;
      }).join('');
    }
  }

  // Recent History Table
  const tbody = document.getElementById('recent-prompts-tbody');
  if (tbody && data.recentHistory) {
    if (data.recentHistory.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; color:#8fa2aa;">No prompts analyzed yet.</td></tr>';
    } else {
      tbody.innerHTML = data.recentHistory.map((item, idx) => {
        const timeStr = new Date(item.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const scoreClass = item.riskLevel === 'HIGH' ? 'high-score' : item.riskLevel === 'MEDIUM' ? 'medium-score' : 'safe-score';
        const statusClass = item.riskLevel === 'HIGH' ? 'danger' : item.riskLevel === 'MEDIUM' ? 'medium-status' : 'safe-status';
        const statusLabel = item.riskLevel === 'HIGH' ? 'High Risk' : item.riskLevel === 'MEDIUM' ? 'Medium' : 'Safe';

        return `
          <tr>
            <td>${String(idx + 1).padStart(2, '0')}</td>
            <td style="max-width:240px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(item.prompt)}</td>
            <td><span class="score ${scoreClass}">${item.riskScore}%</span></td>
            <td><span class="status ${statusClass}">${statusLabel}</span></td>
            <td>${timeStr}</td>
          </tr>
        `;
      }).join('');
    }
  }

  // Gauge
  const gaugeVal = document.getElementById('gauge-value');
  const gaugeText = document.getElementById('gauge-level-text');
  const gaugeContainer = document.getElementById('gauge-container');

  if (gaugeVal) gaugeVal.innerText = `${data.overallRiskScore}%`;
  if (gaugeText) {
    const levelName = data.overallRiskScore >= 70 ? 'CRITICAL HIGH' : data.overallRiskScore >= 30 ? 'MEDIUM-HIGH' : 'LOW';
    gaugeText.innerText = levelName;
  }
  if (gaugeContainer) {
    const fillDeg = Math.round((data.overallRiskScore / 100) * 240);
    gaugeContainer.style.background = `conic-gradient(from 240deg, #00ff66 0deg, #ffaa00 120deg, #ff0055 ${fillDeg}deg, #0b1324 ${fillDeg}deg 240deg)`;
  }
}

// ================= 5. PROMPT HISTORY =================
async function initPromptHistory() {
  const res = await apiFetch('/prompts/history');
  if (!res.success || !res.data) return;

  const records = res.data;
  const tbody = document.getElementById('history-tbody');

  document.getElementById('hist-total').innerText = records.length;
  document.getElementById('hist-safe').innerText = records.filter((r) => r.riskLevel === 'SAFE').length;
  document.getElementById('hist-high').innerText = records.filter((r) => r.riskLevel === 'HIGH').length;

  if (tbody) {
    if (records.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; color:#8fa2aa;">No historical records found.</td></tr>';
    } else {
      tbody.innerHTML = records.map((item, idx) => {
        const timeStr = new Date(item.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const attackType = item.attackCategories?.length > 0 ? item.attackCategories[0] : item.promptType || 'None';
        const statusLabel = item.riskLevel === 'HIGH' ? 'High Risk' : item.riskLevel === 'MEDIUM' ? 'Medium Risk' : 'Safe';
        const statusClass = item.riskLevel === 'HIGH' ? 'danger' : item.riskLevel === 'MEDIUM' ? 'medium-status' : 'safe-status';

        return `
          <tr>
            <td>${String(idx + 1).padStart(2, '0')}</td>
            <td style="max-width:320px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(item.prompt)}</td>
            <td><strong class="${item.riskLevel === 'HIGH' ? 'high-score' : item.riskLevel === 'MEDIUM' ? 'medium-score' : 'safe-score'}">${item.riskScore}%</strong></td>
            <td><span class="status ${statusClass}">${statusLabel}</span></td>
            <td>${attackType}</td>
            <td>${timeStr}</td>
          </tr>
        `;
      }).join('');
    }
  }

  // JSON Export button
  document.getElementById('export-history-btn')?.addEventListener('click', () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(records, null, 2));
    const dlAnchorElem = document.createElement('a');
    dlAnchorElem.setAttribute("href", dataStr);
    dlAnchorElem.setAttribute("download", "secure_prompts_history.json");
    dlAnchorElem.click();
  });
}

// ================= 6. RISK REPORT =================
async function initRiskReport() {
  const res = await apiFetch('/reports/summary');
  if (!res.success || !res.data) return;

  const data = res.data;

  document.getElementById('report-total').innerText = data.totalPrompts;
  document.getElementById('report-safe').innerText = data.safePrompts;
  document.getElementById('report-high').innerText = data.highRiskPrompts;

  document.getElementById('report-legend-safe').innerText = data.safePrompts;
  document.getElementById('report-legend-medium').innerText = data.mediumPrompts;
  document.getElementById('report-legend-high').innerText = data.highRiskPrompts;

  document.getElementById('report-pie-total').innerText = data.totalPrompts;
  document.getElementById('report-gauge-score').innerText = `${data.overallRiskScore}%`;

  // Update Pie Chart
  const total = data.totalPrompts || 1;
  const safePct = Math.round((data.safePrompts / total) * 100);
  const medPct = Math.round((data.mediumPrompts / total) * 100) + safePct;

  const pie = document.getElementById('report-pie-chart');
  if (pie) {
    pie.style.background = `conic-gradient(#00e894 0% ${safePct}%, #ffc107 ${safePct}% ${medPct}%, #ff5757 ${medPct}% 100%)`;
  }

  // Rules breakdown
  const rulesTbody = document.getElementById('report-rules-tbody');
  if (rulesTbody && data.mostTriggeredRules) {
    rulesTbody.innerHTML = data.mostTriggeredRules.map((rule) => `
      <tr>
        <td>${rule.name}</td>
        <td><span class="status medium-status">${rule.category || 'Prompt Security'}</span></td>
        <td><strong>${rule.count}</strong></td>
      </tr>
    `).join('');
  }
}

// ================= 7. ATTACK LOGS =================
async function initAttackLog() {
  const res = await apiFetch('/attacks/logs');
  if (!res.success || !res.data) return;

  const attacks = res.data.attacks || [];
  const stats = res.data.stats || {};

  document.getElementById('attack-total').innerText = stats.totalAttacks || attacks.length;
  document.getElementById('attack-blocked').innerText = stats.blockedAttacks || attacks.filter((a) => a.status === 'Blocked').length;
  document.getElementById('attack-active').innerText = stats.activeThreats || attacks.filter((a) => a.status === 'Warning').length;

  const tbody = document.getElementById('attack-logs-tbody');
  if (tbody) {
    if (attacks.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; color:#8fa2aa;">No malicious attack logs detected yet.</td></tr>';
    } else {
      tbody.innerHTML = attacks.map((item) => {
        const timeStr = new Date(item.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const statusClass = item.status === 'Blocked' ? 'danger' : 'medium-status';

        return `
          <tr>
            <td><strong>${item.id}</strong></td>
            <td style="max-width:300px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(item.prompt)}</td>
            <td>${item.attackType}</td>
            <td><strong class="high-score">${item.riskScore}%</strong></td>
            <td><span class="status ${statusClass}">${item.status}</span></td>
            <td>${timeStr}</td>
          </tr>
        `;
      }).join('');
    }
  }
}

// ================= 8. USERS / PROFILE =================
async function initUsers() {
  const res = await apiFetch('/users/profile');
  if (!res.success || !res.data) return;

  const data = res.data;
  const user = data.user;

  document.getElementById('user-total-analyzed').innerText = data.totalPromptsAnalyzed || 0;
  document.getElementById('user-high-risk-count').innerText = data.highRiskDetected || 0;
  document.getElementById('user-account-status').innerText = user.status || 'Active';

  document.getElementById('info-user-name').innerText = user.name;
  document.getElementById('info-user-email').innerText = user.email;
  document.getElementById('info-user-role').innerText = user.role;
  document.getElementById('info-user-status').innerText = user.status;
  document.getElementById('info-user-lastlogin').innerText = user.lastLogin ? new Date(user.lastLogin).toLocaleString() : 'Just now';

  const tbody = document.getElementById('user-activity-tbody');
  if (tbody && data.recentActivity) {
    if (data.recentActivity.length === 0) {
      tbody.innerHTML = '<tr><td colspan="2" style="text-align:center; color:#8fa2aa;">No recent user activity recorded.</td></tr>';
    } else {
      tbody.innerHTML = data.recentActivity.map((act) => {
        const timeStr = new Date(act.createdAt).toLocaleString();
        return `
          <tr>
            <td>${act.activity}: ${escapeHtml(act.details || '')}</td>
            <td>${timeStr}</td>
          </tr>
        `;
      }).join('');
    }
  }
}

// ================= 9. SETTINGS =================
async function initSettings() {
  const res = await apiFetch('/settings');
  if (!res.success || !res.data) return;

  const settings = res.data;

  // Populate UI
  document.getElementById('card-detection-status').innerText = settings.detectionEnabled ? 'Enabled' : 'Disabled';
  document.getElementById('card-risk-threshold').innerText = `${settings.riskThreshold}%`;
  document.getElementById('card-notifications').innerText = settings.emailNotifications || settings.securityAlerts ? 'ON' : 'OFF';

  document.getElementById('setting-system-name').value = settings.systemName || 'Secure Prompts';
  document.getElementById('setting-language').value = settings.language || 'English';
  document.getElementById('setting-risk-threshold').value = settings.riskThreshold || 70;

  document.getElementById('setting-detection-enabled').checked = !!settings.detectionEnabled;
  document.getElementById('setting-attack-logging').checked = !!settings.attackLogging;
  document.getElementById('setting-risk-reports').checked = !!settings.riskReports;
  document.getElementById('setting-auto-block').checked = !!settings.autoBlock;

  document.getElementById('setting-email-notif').checked = !!settings.emailNotifications;
  document.getElementById('setting-security-alerts').checked = !!settings.securityAlerts;
  document.getElementById('setting-weekly-reports').checked = !!settings.weeklyReports;
  document.getElementById('setting-sms-alerts').checked = !!settings.smsAlerts;

  const saveBtn = document.getElementById('save-settings-btn');
  const alertBox = document.getElementById('settings-alert');

  saveBtn?.addEventListener('click', async () => {
    const payload = {
      systemName: document.getElementById('setting-system-name').value,
      language: document.getElementById('setting-language').value,
      riskThreshold: parseInt(document.getElementById('setting-risk-threshold').value, 10),
      detectionEnabled: document.getElementById('setting-detection-enabled').checked,
      attackLogging: document.getElementById('setting-attack-logging').checked,
      riskReports: document.getElementById('setting-risk-reports').checked,
      autoBlock: document.getElementById('setting-auto-block').checked,
      emailNotifications: document.getElementById('setting-email-notif').checked,
      securityAlerts: document.getElementById('setting-security-alerts').checked,
      weeklyReports: document.getElementById('setting-weekly-reports').checked,
      smsAlerts: document.getElementById('setting-sms-alerts').checked,
    };

    saveBtn.disabled = true;
    saveBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Saving...';

    const updateRes = await apiFetch('/settings', {
      method: 'POST',
      body: JSON.stringify(payload),
    });

    saveBtn.disabled = false;
    saveBtn.innerHTML = '<i class="fa-solid fa-floppy-disk"></i> Save Settings';

    if (updateRes.success) {
      alertBox.innerText = 'Settings successfully updated and saved to PostgreSQL database!';
      alertBox.style.display = 'block';

      document.getElementById('card-detection-status').innerText = payload.detectionEnabled ? 'Enabled' : 'Disabled';
      document.getElementById('card-risk-threshold').innerText = `${payload.riskThreshold}%`;
      document.getElementById('card-notifications').innerText = payload.emailNotifications || payload.securityAlerts ? 'ON' : 'OFF';

      setTimeout(() => {
        alertBox.style.display = 'none';
      }, 4000);
    } else {
      alert('Failed to save settings: ' + (updateRes.error?.message || 'Unknown error'));
    }
  });
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
