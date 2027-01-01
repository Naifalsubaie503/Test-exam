const SESSION_KEY = 'hse_admin_access_token';
const config = window.HSE_CONFIG || {};
const url = String(config.supabaseUrl || '').replace(/\/$/, '');
const anonKey = config.supabaseAnonKey || '';
let accessToken = sessionStorage.getItem(SESSION_KEY);
let submissions = [];
const turnstileSiteKey = config.turnstileSiteKey || '';
let loginTurnstileWidgetId = null;
let loginCaptchaToken = null;

const connectionStatus = document.getElementById('connectionStatus');
connectionStatus.textContent = url && anonKey
  ? 'Supabase project configuration found.'
  : 'Not configured. Set supabaseUrl and supabaseAnonKey in config.js.';
connectionStatus.style.color = url && anonKey ? 'var(--success)' : 'var(--danger)';

document.getElementById('loginBtn').addEventListener('click', login);
document.getElementById('adminPassword').addEventListener('keydown', event => {
  if (event.key === 'Enter') login();
});

async function login() {
  if (!url || !anonKey) return message('Configure Supabase in config.js first.', 'loginMessage');
  if (!loginCaptchaToken) {
    if (!turnstileSiteKey) return message('Human verification is not configured. Ask the administrator to finish security setup.', 'loginMessage');
    if (!window.turnstile) return message('Security verification is loading or unavailable. Refresh the page and try again.', 'loginMessage');
    if (loginTurnstileWidgetId === null) {
      loginTurnstileWidgetId = window.turnstile.render('#adminTurnstileWidget', {
        sitekey: turnstileSiteKey,
        action: 'hse_admin_login',
        callback: token => {
          loginCaptchaToken = token;
          message('Security check complete. Select Sign in again.', 'loginMessage', false);
        },
        'expired-callback': () => {
          loginCaptchaToken = null;
          message('Security check expired. Complete it again.', 'loginMessage');
        },
        'error-callback': () => {
          loginCaptchaToken = null;
          message('Security check failed to load. Refresh the challenge.', 'loginMessage');
        }
      });
    } else {
      window.turnstile.reset(loginTurnstileWidgetId);
    }
    return message('Complete the security check, then select Sign in again.', 'loginMessage');
  }
  message('', 'loginMessage', false);
  const captchaToken = loginCaptchaToken;
  loginCaptchaToken = null;
  const email = document.getElementById('adminEmail').value.trim();
  const password = document.getElementById('adminPassword').value;
  try {
    const response = await fetch(`${url}/auth/v1/token?grant_type=password`, {
      method:'POST',
      headers:{apikey:anonKey,'Content-Type':'application/json'},
      body:JSON.stringify({email,password,captcha_token:captchaToken})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.msg || result.message || 'Login failed.');
    if (typeof result.access_token !== 'string' || !result.access_token) {
      throw new Error('Authentication response did not contain a valid session.');
    }
    accessToken = result.access_token;
    if (!await refresh()) {
      accessToken = null;
      return;
    }
    sessionStorage.setItem(SESSION_KEY, accessToken);
    document.getElementById('adminPassword').value = '';
    showDashboard();
  } catch (error) {
    message(error.message, 'loginMessage');
    if (window.turnstile && loginTurnstileWidgetId !== null) window.turnstile.reset(loginTurnstileWidgetId);
    loginCaptchaToken = null;
  }
}

function showDashboard() {
  document.getElementById('loginPanel').classList.add('hidden');
  document.getElementById('adminDashboard').classList.remove('hidden');
  updateQuestionStats();
}

if (accessToken && url && anonKey) restoreSession();

async function restoreSession() {
  if (await refresh()) {
    showDashboard();
  } else {
    accessToken = null;
    sessionStorage.removeItem(SESSION_KEY);
  }
}

async function callAdmin(action,payload={}) {
  const response = await fetch(`${url}/functions/v1/hse-exam`, {
    method:'POST',
    headers:{
      apikey:anonKey,
      Authorization:`Bearer ${accessToken}`,
      'Content-Type':'application/json'
    },
    body:JSON.stringify({action,...payload})
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Administrator request failed.');
  return result;
}

document.getElementById('signOutBtn').addEventListener('click', () => {
  sessionStorage.removeItem(SESSION_KEY);
  location.reload();
});

document.getElementById('refreshBtn').addEventListener('click', refresh);
document.getElementById('refreshSecurityBtn').addEventListener('click', refreshSecurityEvents);
async function refresh() {
  if (!accessToken) return false;
  try {
    const result = await callAdmin('admin_results');
    if (!Array.isArray(result.submissions)) throw new Error('Invalid results response.');
    submissions = result.submissions;
    renderSubmissions();
    refreshSecurityEvents();
    return true;
  } catch (error) {
    const target = document.getElementById('loginPanel').classList.contains('hidden')
      ? 'adminMessage'
      : 'loginMessage';
    message(error.message, target);
    return false;
  }
}


async function refreshSecurityEvents() {
  const body = document.getElementById('securityRows');
  try {
    const result = await callAdmin('admin_security_events');
    const events = Array.isArray(result.events) ? result.events : [];
    body.replaceChildren();
    if (!events.length) {
      const row = document.createElement('tr');
      const cell = document.createElement('td');
      cell.colSpan = 5;
      cell.textContent = 'No security events recorded.';
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    const labels = {
      rate_limited:'Rate limit triggered',
      turnstile_rejected:'Human check rejected',
      turnstile_blocked:'Repeated failed human checks',
      security_unavailable:'Security control unavailable',
      submission_saved:'Exam submission accepted',
      admin_denied:'Unauthorised admin request',
      invalid_request:'Invalid request rejected'
    };
    events.forEach(event => {
      const row = document.createElement('tr');
      const values = [
        formatDate(event.created_at),
        labels[event.event_type] || String(event.event_type || 'Security event'),
        event.exam_id || '—',
        event.identity_hash ? String(event.identity_hash).slice(0, 12) + '…' : '—',
        event.http_status == null ? '—' : String(event.http_status)
      ];
      values.forEach(value => {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
  } catch (error) {
    body.replaceChildren();
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 5;
    cell.textContent = 'Security log unavailable. Apply supabase-security-hardening.sql and deploy the protected Edge Function.';
    row.appendChild(cell);
    body.appendChild(row);
  }
}

function renderSubmissions() {
  const body = document.getElementById('submissionRows');
  body.innerHTML = submissions.length ? submissions.map(row => `
    <tr>
      <td>${row.exam_id === 'scenario' ? 'Scenario-Based' : 'General HSE'}</td>
      <td>${escapeHtml(row.candidate_name || '')}</td>
      <td>${escapeHtml(row.student_id || '')}</td>
      <td>${escapeHtml(row.department || '')}</td>
      <td><strong>${Number(row.score)}%</strong></td>
      <td>${Number(row.correct)}/${Number(row.total)}</td>
      <td class="${row.passed?'pass':'fail'}">${row.passed?'PASS':'NOT PASS'}</td>
      <td>${formatDate(row.submitted_at)}</td>
    </tr>    `).join('') : '<tr><td colspan="8">No submissions yet</td></tr>';
  document.getElementById('statAttempts').textContent = submissions.length;
  document.getElementById('statPass').textContent = submissions.filter(row => row.passed).length;
  const average = submissions.length
    ? Math.round(submissions.reduce((sum,row) => sum + Number(row.score || 0),0) / submissions.length)
    : 0;
  document.getElementById('statAverage').textContent = average + '%';
}

document.getElementById('importBtn').addEventListener('click', async () => {
  const file = document.getElementById('questionFile').files[0];
  const examId = document.getElementById('examBankSelect').value;
  let text = document.getElementById('questionJson').value.trim();
  let questions;
  try {
    if (file) text = await file.text();
    if (!text) return message('Choose a file or paste JSON.', 'adminMessage');
    if (file && !/\.json$/i.test(file.name)) {
      throw new Error('Only an approved JSON question bank is accepted. HTML answer guides do not contain verified four-option questions.');
    }
    questions = JSON.parse(text);
  } catch (error) {
    return message(error instanceof Error ? error.message : 'Could not parse the question file.', 'adminMessage');
  }
  const count = Array.isArray(questions) ? questions.length : 0;
  questions = normalizeQuestions(questions);
  if (count !== 100 || questions.length !== 100) {
    return message('Each exam requires exactly 100 approved questions with four distinct options and a correct-answer index. No questions were imported.', 'adminMessage');
  }
  try {
    await callAdmin('publish_questions', {examId,questions});
    updateQuestionStats(questions.length);
    message(`${questions.length} questions published.`, 'adminMessage', false);
  } catch (error) {
    message(error.message, 'adminMessage');
  }
});

function normalizeQuestions(input) {
  if (!Array.isArray(input)) return [];
  return input.filter(item => item && typeof item.question === 'string' && item.question.trim() &&
      Array.isArray(item.options) && item.options.length === 4 &&
      item.options.every(option => typeof option === 'string' && option.trim()) &&
      typeof item.answer === 'number' && Number.isInteger(item.answer) &&
      (item.section === undefined || typeof item.section === 'string'))
    .map(item => ({
      section:String(item.section || 'General'),
      question:String(item.question),
      options:item.options.map(String),
      answer:Number(item.answer)
    }))
    .filter(item =>
      Number.isInteger(item.answer) &&
      item.answer >= 0 &&
      item.answer < item.options.length &&
      new Set(item.options.map(option => option.trim().toLowerCase())).size === 4
    );
}

function updateQuestionStats(count) {
  if (count !== undefined) document.getElementById('statBank').textContent = count;
  else document.getElementById('statBank').textContent = '—';
}

document.getElementById('exportBtn').addEventListener('click', () => {
  if (!submissions.length) return;
  const fields = ['exam_id','candidate_name','student_id','department','email','score','correct','total','unanswered','passed','submitted_at'];
  const csv = [fields.join(','), ...submissions.map(row => fields.map(field => {
    let value = row[field] == null ? '' : String(row[field]);
    if (/^[\s]*[=+\-@]/.test(value)) value = `'${value}`;
    value = value.replace(/"/g,'""');
    return `"${value}"`;
  }).join(','))].join('\n');
  const blob = new Blob([csv], {type:'text/csv'});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'hse-submissions.csv';
  link.click();
  URL.revokeObjectURL(link.href);
});

function formatDate(value) {
  return value ? new Date(value).toLocaleString() : '';
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'})[char]);
}
function message(text,id,isError=true) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.style.color = isError ? 'var(--danger)' : 'var(--success)';
}
