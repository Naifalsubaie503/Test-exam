const SESSION_KEY = 'hse_admin_access_token';
const config = window.HSE_CONFIG || {};
const url = String(config.supabaseUrl || '').replace(/\/$/, '');
const anonKey = config.supabaseAnonKey || '';
let accessToken = sessionStorage.getItem(SESSION_KEY);
let refreshToken = sessionStorage.getItem('hse_admin_refresh_token');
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
    refreshToken = result.refresh_token || '';
    if (!await refresh()) {
      accessToken = null;
      return;
    }
    await syncSiteSession();
    sessionStorage.setItem(SESSION_KEY, accessToken);
    if (refreshToken) sessionStorage.setItem('hse_admin_refresh_token', refreshToken);
    document.getElementById('adminPassword').value = '';
    showDashboard();
    loadEmployeeAdminData();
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
  let valid = await refresh();
  if (!valid && refreshToken) {
    try {
      await refreshAdminAuthSession();
      valid = await refresh();
    } catch {
      valid = false;
    }
  }
  if (valid) {
    try {
      await syncSiteSession();
      showDashboard();
      loadEmployeeAdminData();
    } catch (error) {
      accessToken = null;
      refreshToken = null;
      sessionStorage.removeItem(SESSION_KEY);
      sessionStorage.removeItem('hse_admin_refresh_token');
      message(error.message, 'loginMessage');
    }
  } else {
    accessToken = null;
    refreshToken = null;
    sessionStorage.removeItem(SESSION_KEY);
    sessionStorage.removeItem('hse_admin_refresh_token');
  }
}

async function refreshAdminAuthSession() {
  const response = await fetch(`${url}/auth/v1/token?grant_type=refresh_token`, {
    method:'POST',
    headers:{apikey:anonKey,'Content-Type':'application/json'},
    body:JSON.stringify({refresh_token:refreshToken})
  });
  const result = await response.json();
  if (!response.ok || !result.access_token || !result.refresh_token) {
    throw new Error('Administrator session expired. Sign in again.');
  }
  accessToken = result.access_token;
  refreshToken = result.refresh_token;
  sessionStorage.setItem(SESSION_KEY, accessToken);
  sessionStorage.setItem('hse_admin_refresh_token', refreshToken);
}

async function syncSiteSession() {
  const response = await fetch('/api/session', {
    method:'POST',
    headers:{Authorization:`Bearer ${accessToken}`},
    credentials:'same-origin'
  });
  if (!response.ok) throw new Error('Administrator access could not be verified for the protected site.');
  const result = await response.json();
  if (result.role !== 'admin') throw new Error('This account is not authorized for the administrator portal.');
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

document.getElementById('signOutBtn').addEventListener('click', async () => {
  try {
    await fetch(`${url}/auth/v1/logout`, {
      method:'POST',
      headers:{apikey:anonKey,Authorization:`Bearer ${accessToken}`}
    });
  } catch {}
  await fetch('/api/logout', {method:'POST', credentials:'same-origin'});
  sessionStorage.removeItem(SESSION_KEY);
  sessionStorage.removeItem('hse_admin_refresh_token');
  location.replace('/login.html');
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
    refreshBankStatus();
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

async function refreshBankStatus() {
  const container = document.getElementById('examBankStatus');
  if (!container) return;
  container.textContent = 'Checking question banks…';
  try {
    const result = await callAdmin('admin_exam_status');
    const banks = Array.isArray(result.banks) ? result.banks : [];
    container.replaceChildren();
    banks.forEach(bank => {
      const row = document.createElement('p');
      row.className = 'bank-readiness-row';
      const label = bank.examId === 'general'
        ? 'General Construction HSE'
        : bank.examId === 'standard' ? 'Standard Basic Safety' : 'Scenario-Based Exam';
      const status = bank.ready ? 'READY' : 'NOT READY';
      row.textContent = bank.examId === 'general'
        ? label + ': ' + status + ' — ' + bank.questionCount + '/100 questions, ' + bank.answerKeyCount + '/100 answer keys'
        : label + ': ' + status + ' — ' + bank.questionCount + '/100 questions, ' + bank.answerKeyCount + '/100 answer keys, ' + (bank.explanationCount || 0) + '/100 Arabic explanations, ' + (bank.referenceCount || 0) + '/100 referenced questions, ' + (bank.allOptionsExplainedCount || 0) + '/100 full option explanations';
      container.appendChild(row);
      if (Array.isArray(bank.errors) && bank.errors.length) {
        const detail = document.createElement('small');
        detail.textContent = bank.errors.join(' · ');
        container.appendChild(detail);
      }
    });
    if (!banks.length) container.textContent = 'No question bank status returned.';
  } catch (error) {
    container.textContent = error.message || 'Question bank status could not be loaded.';
  }
}

function renderSubmissions() {
  const body = document.getElementById('submissionRows');
  body.innerHTML = submissions.length ? submissions.map(row => `
    <tr>
      <td>${row.exam_id === 'standard' ? 'Standard Basic Safety' : row.exam_id === 'scenario' ? 'Scenario-Based' : 'General HSE'}</td>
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

document.getElementById('exportScenarioLearningTemplateBtn')?.addEventListener('click', async () => {
  if (!accessToken) return message('Sign in as an administrator first.', 'adminMessage');
  const button = document.getElementById('exportScenarioLearningTemplateBtn');
  button.disabled = true;
  try {
    const result = await callAdmin('admin_export_scenario_template');
    if (!Array.isArray(result.questions) || result.questions.length !== 100) {
      throw new Error('The current Scenario question bank could not be exported.');
    }
    const file = {
      bankId: 'scenario-learning-content',
      bankName: 'CONSTRUCTION HSE SCENARIO-BASED',
      note: 'Fill Arabic explanations, technical references and explanations for all four options. Do not change position or question text.',
      questions: result.questions
    };
    const blob = new Blob([JSON.stringify(file, null, 2)], {type:'application/json'});
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'scenario-learning-content-template.json';
    link.click();
    URL.revokeObjectURL(link.href);
    message('Scenario learning template exported. Existing questions and answer keys were not changed.', 'adminMessage', false);
  } catch (error) {
    message(error.message || 'Could not export the Scenario learning template.', 'adminMessage');
  } finally {
    button.disabled = false;
  }
});

document.getElementById('importBtn').addEventListener('click', async () => {
  const file = document.getElementById('questionFile').files[0];
  const examId = document.getElementById('examBankSelect').value;
  let text = document.getElementById('questionJson').value.trim();
  let parsed;
  try {
    if (file) text = await file.text();
    if (!text) return message('Choose a file or paste JSON.', 'adminMessage');
    if (file && !/\\.json$/i.test(file.name)) {
      throw new Error('Only a JSON question bank is accepted.');
    }
    parsed = JSON.parse(text);
  } catch (error) {
    return message(error instanceof Error ? error.message : 'Could not parse the question file.', 'adminMessage');
  }

  let questions = [];
  let technicalReviewConfirmed = false;
  if (examId === 'general') {
    if (!document.getElementById('standardReviewConfirmation')?.checked) {
      return message('Confirm the General Construction HSE bank has completed technical review before publishing.', 'adminMessage');
    }
    const input = Array.isArray(parsed) ? parsed : parsed?.questions;
    questions = normalizeGeneralQuestions(input);
    technicalReviewConfirmed = true;
    if (questions.length !== 100) {
      return message('The General bank must contain exactly 100 unique MCQs with four distinct options and one correct answer per question.', 'adminMessage');
    }
  } else if (examId === 'standard') {
    const approval = document.getElementById('standardReviewConfirmation');
    if (!approval?.checked) {
      return message('Complete and confirm the Standard Basic Safety technical review before publishing this bank.', 'adminMessage');
    }
    if (!parsed || parsed.bankId !== 'standard-basic-safety' || !Array.isArray(parsed.questions)) {
      return message('Select the STANDARD BASIC SAFETY MCQ bank file, not the older direct question-and-answer file.', 'adminMessage');
    }
    questions = normalizeStandardQuestions(parsed.questions);
    technicalReviewConfirmed = true;
    if (questions.length !== 100) {
      return message('The Standard bank must contain 100 unique MCQs with four distinct options, one correct answer, Arabic explanation and references.', 'adminMessage');
    }
  } else if (examId === 'scenario') {
    if (!document.getElementById('standardReviewConfirmation')?.checked) {
      return message('Confirm the Scenario Arabic explanations, option explanations and technical references have completed review.', 'adminMessage');
    }
    if (!parsed || parsed.bankId !== 'scenario-learning-content' || !Array.isArray(parsed.questions)) {
      return message('Use the Scenario Learning Content template exported from this admin panel. This updates explanations only and does not replace questions or answer keys.', 'adminMessage');
    }
    questions = normalizeScenarioLearningContent(parsed.questions);
    technicalReviewConfirmed = true;
    if (questions.length !== 100) {
      return message('Scenario learning content must match all 100 existing questions and include Arabic explanations, references and an explanation for each of the four options.', 'adminMessage');
    }
  } else {
    return message('This exam is not enabled for publishing.', 'adminMessage');
  }

  try {
    await callAdmin('publish_questions', {examId,questions,technicalReviewConfirmed});
    updateQuestionStats(questions.length);
    const examLabel = examId === 'general'
      ? 'General Construction HSE'
      : examId === 'standard' ? 'Standard Basic Safety' : 'Scenario-Based Exam';
    message(`${questions.length} questions published to ${examLabel}.`, 'adminMessage', false);
    refreshBankStatus();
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

function normalizeGeneralQuestions(input) {
  if (!Array.isArray(input) || input.length !== 100) return [];
  const normalized = normalizeQuestions(input);
  if (normalized.length !== 100) return [];
  const uniqueQuestions = new Set(normalized.map(item => item.question.trim().toLowerCase()));
  if (uniqueQuestions.size !== 100) return [];
  return normalized;
}

function normalizeStandardQuestions(input) {
  if (!Array.isArray(input) || input.length !== 100) return [];
  const ids = new Set();
  const questionTexts = new Set();
  const output = [];
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return [];
    const id = String(item.id || '').trim();
    const question = String(item.question || '').trim();
    const section = String(item.section || '').trim();
    const difficulty = String(item.difficulty || '');
    const options = Array.isArray(item.options) ? item.options.map(value => String(value).trim()) : [];
    const answer = Number(item.answer);
    const arabicExplanation = String(item.arabicExplanation || '').trim();
    const references = Array.isArray(item.references) ? item.references : [];
    if (!id || ids.has(id) || !question || questionTexts.has(question.toLowerCase()) ||
        !section || !['basic','intermediate','advanced'].includes(difficulty) ||
        options.length !== 4 || options.some(value => !value) ||
        new Set(options.map(value => value.toLowerCase())).size !== 4 ||
        !Number.isInteger(answer) || answer < 0 || answer > 3 ||
        !arabicExplanation || references.length === 0) return [];
    ids.add(id);
    questionTexts.add(question.toLowerCase());
    output.push({id,section,difficulty,question,options,answer,arabicExplanation,references});
  }
  return output;
}

function normalizeScenarioLearningContent(input) {
  if (!Array.isArray(input) || input.length !== 100) return [];
  const positions = new Set();
  const output = [];
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return [];
    const position = Number(item.position);
    const question = String(item.question || '').trim();
    const difficulty = String(item.difficulty || '');
    const arabicExplanation = String(item.arabicExplanation || '').trim();
    const references = Array.isArray(item.references) ? item.references : [];
    const optionExplanations = {};
    for (const key of ['0','1','2','3']) {
      const value = item.optionExplanations?.[key];
      if (typeof value !== 'string' || !value.trim()) return [];
      optionExplanations[key] = value.trim();
    }
    if (!Number.isInteger(position) || position < 1 || position > 100 || positions.has(position) ||
        !question || !['basic','intermediate','advanced'].includes(difficulty) ||
        !arabicExplanation || references.length === 0) return [];
    positions.add(position);
    output.push({position,question,difficulty,arabicExplanation,references,optionExplanations});
  }
  return positions.size === 100 ? output : [];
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
  }).join(','))].join('\\n');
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


// Employee account, profile-record and audit management.
const employeeCache = [];
let activationCodeForCopy = '';
let credentialForWhatsApp = '';
let credentialEmployeeIdForWhatsApp = '';
let credentialTypeForWhatsApp = 'activation code';
async function callIdentity(action, payload = {}) {
  const response = await fetch(`${url}/functions/v1/hse-identity`, {
    method:'POST',
    headers:{
      apikey:anonKey,
      Authorization:`Bearer ${accessToken}`,
      'Content-Type':'application/json'
    },
    body:JSON.stringify({action,...payload})
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Employee management request failed.');
  return result;
}

async function loadEmployeeAdminData() {
  await loadEmployees();
  await Promise.all([loadEmployeeRecords(), loadEmployeeAudit()]);
}

async function loadEmployees() {
  const body = document.getElementById('employeeRows');
  if (!body) return;
  try {
    const result = await callIdentity('admin_list_employees');
    employeeCache.splice(0, employeeCache.length, ...(result.employees || []));
    body.replaceChildren();
    if (!employeeCache.length) {
      addTableMessage(body, 5, 'No employee IDs are registered.');
      return;
    }
    employeeCache.forEach(employee => {
      const row = document.createElement('tr');
      addCell(row, employee.employee_id);
      addCell(row, employee.full_name || (employee.registered ? 'Name unavailable' : 'Not registered'));
      const phoneCell = document.createElement('td');
      const phoneInput = document.createElement('input');
      phoneInput.type = 'tel';
      phoneInput.inputMode = 'tel';
      phoneInput.placeholder = '05XXXXXXXX';
      phoneInput.value = employee.contact_phone ? '+' + employee.contact_phone : '';
      phoneInput.setAttribute('aria-label', 'Contact mobile for employee ' + employee.employee_id);
      phoneInput.style.minWidth = '145px';
      const savePhone = makeActionButton('Save number', async () => {
        try {
          const saved = await callIdentity('admin_update_employee_phone', {employeeId:employee.employee_id,phone:phoneInput.value});
          phoneInput.value = '+' + saved.contactPhone;
          employee.contact_phone = saved.contactPhone;
          message('Contact number saved for Employee ID ' + employee.employee_id + '.', 'activationCodeMessage', false);
        } catch (error) { message(error.message, 'activationCodeMessage'); }
      });
      phoneCell.append(phoneInput, savePhone);
      row.appendChild(phoneCell);
      addCell(row, employee.status === 'active'
        ? (employee.must_change_password ? 'Password change required' : 'Active')
        : employee.status === 'disabled' ? 'Disabled' : 'Awaiting activation');
      addCell(row, employee.activated_at ? formatDate(employee.activated_at) : '—');
      const actions = document.createElement('td');
      if (!employee.registered && employee.status === 'available') {
        const issue = makeActionButton('Issue activation code', async () => {
          try {
            const issued = await callIdentity('admin_issue_activation', {employeeId:employee.employee_id});
            activationCodeForCopy = issued.activationCode;
            credentialForWhatsApp = issued.activationCode;
            credentialEmployeeIdForWhatsApp = employee.employee_id;
            credentialTypeForWhatsApp = 'activation code';
            document.getElementById('openActivationWhatsAppBtn').hidden = false;
            document.getElementById('activationCodeValue').textContent = activationCodeForCopy;
            document.getElementById('activationCodeBox').classList.remove('hidden');
            message('Activation code issued for employee ' + employee.employee_id + '. Copy and deliver it privately.', 'activationCodeMessage', false);
          } catch (error) {
            message(error.message, 'activationCodeMessage');
          }
        });
        actions.appendChild(issue);
      }
      if (employee.registered) {
        const toggle = makeActionButton(employee.status === 'disabled' ? 'Enable' : 'Disable', async () => {
          const next = employee.status === 'disabled' ? 'active' : 'disabled';
          if (!confirm((next === 'disabled' ? 'Disable' : 'Enable') + ' access for Employee ID ' + employee.employee_id + '?')) return;
          try {
            await callIdentity('admin_set_employee_status', {employeeId:employee.employee_id,status:next});
            await loadEmployees();
            await loadEmployeeAudit();
          } catch (error) {
            message(error.message, 'activationCodeMessage');
          }
        });
        actions.appendChild(toggle);
        const reset = makeActionButton('Reset password', async () => {
          if (!confirm('Issue a temporary password for Employee ID ' + employee.employee_id + '? The employee must change it after signing in.')) return;
          try {
            const result = await callIdentity('admin_reset_password', {employeeId:employee.employee_id});
            activationCodeForCopy = result.temporaryPassword;
            credentialForWhatsApp = result.temporaryPassword;
            credentialEmployeeIdForWhatsApp = employee.employee_id;
            credentialTypeForWhatsApp = 'temporary password';
            document.getElementById('openActivationWhatsAppBtn').hidden = false;
            document.getElementById('activationCodeValue').textContent = activationCodeForCopy;
            document.getElementById('activationCodeBox').classList.remove('hidden');
            message('Temporary password issued for Employee ID ' + employee.employee_id + '. Share it privately. The employee must change it in My Profile.', 'activationCodeMessage', false);
            await loadEmployeeAudit();
          } catch (error) {
            message(error.message, 'activationCodeMessage');
          }
        });
        actions.appendChild(reset);
        const edit = makeActionButton('Edit name', async () => {
          const name = prompt('Enter the corrected employee full name:', employee.full_name || '');
          if (name === null || !name.trim()) return;
          try {
            const profile = await callIdentity('admin_update_profile', {userId:employee.user_id,fullName:name.trim()});
            await loadEmployees();
            await loadEmployeeAudit();
            message('Employee profile updated.', 'activationCodeMessage', false);
          } catch (error) {
            message(error.message, 'activationCodeMessage');
          }
        });
        actions.appendChild(edit);
      }
      row.appendChild(actions);
      body.appendChild(row);
    });
  } catch (error) {
    body.replaceChildren();
    addTableMessage(body, 5, error.message);
  }
}

async function loadEmployeeRecords() {
  const body = document.getElementById('employeeRecordRows');
  if (!body) return;
  try {
    const result = await callIdentity('admin_list_records');
    body.replaceChildren();
    const records = result.records || [];
    if (!records.length) {
      addTableMessage(body, 6, 'No employee reports or observations have been submitted.');
      return;
    }
    records.forEach(record => {
      const row = document.createElement('tr');
      addCell(row, formatDate(record.created_at));
      addCell(row, record.employee ? record.employee.full_name + ' (' + record.employee.employee_id + ')' : 'Unknown employee');
      addCell(row, record.record_type === 'observation' ? 'Observation' : 'Report');
      addCell(row, record.title);
      addCell(row, record.status);
      const action = document.createElement('td');
      action.appendChild(makeActionButton('Review / edit', async () => {
        const title = prompt('Record title:', record.title);
        if (title === null) return;
        const details = prompt('Record details:', record.details);
        if (details === null) return;
        const location = prompt('Location:', record.location || '');
        if (location === null) return;
        const status = prompt('Status: submitted, under_review, or closed', record.status);
        if (status === null) return;
        try {
          await callIdentity('admin_update_record', {
            recordId:record.id,title:title.trim(),details:details.trim(),location:location.trim(),status:status.trim()
          });
          await loadEmployeeRecords();
          await loadEmployeeAudit();
          message('Employee record updated and audit entry saved.', 'adminMessage', false);
        } catch (error) {
          message(error.message, 'adminMessage');
        }
      }));
      row.appendChild(action);
      body.appendChild(row);
    });
  } catch (error) {
    body.replaceChildren();
    addTableMessage(body, 6, error.message);
  }
}

async function loadEmployeeAudit() {
  const body = document.getElementById('employeeAuditRows');
  if (!body) return;
  try {
    const result = await callIdentity('admin_audit_log');
    body.replaceChildren();
    const events = result.events || [];
    if (!events.length) {
      addTableMessage(body, 5, 'No employee activity has been recorded yet.');
      return;
    }
    const employeeByUser = new Map(employeeCache.map(item => [item.user_id, item]));
    events.forEach(event => {
      const row = document.createElement('tr');
      const employee = employeeByUser.get(event.employee_user_id);
      addCell(row, formatDate(event.created_at));
      const eventEmployeeId = event.new_values?.employee_id || event.old_values?.employee_id || '';
      addCell(row, employee
        ? employee.employee_id + ' — ' + employee.full_name
        : eventEmployeeId || '—');
      addCell(row, event.action);
      addCell(row, event.actor_user_id || 'System');
      addCell(row, event.record_id ? 'Record ' + event.record_id.slice(0, 8) : 'Account/profile change');
      body.appendChild(row);
    });
  } catch (error) {
    body.replaceChildren();
    addTableMessage(body, 5, error.message);
  }
}

function addCell(row, value) {
  const cell = document.createElement('td');
  cell.textContent = value == null ? '' : String(value);
  row.appendChild(cell);
}

function addTableMessage(body, colspan, value) {
  const row = document.createElement('tr');
  const cell = document.createElement('td');
  cell.colSpan = colspan;
  cell.textContent = value;
  row.appendChild(cell);
  body.appendChild(row);
}

function makeActionButton(label, action) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'secondary';
  button.textContent = label;
  button.style.margin = '2px';
  button.addEventListener('click', action);
  return button;
}

document.getElementById('refreshEmployeesBtn')?.addEventListener('click', loadEmployees);
document.getElementById('refreshEmployeeRecordsBtn')?.addEventListener('click', loadEmployeeRecords);
document.getElementById('refreshEmployeeAuditBtn')?.addEventListener('click', async () => {
  await loadEmployees();
  await loadEmployeeAudit();
});
document.getElementById('copyActivationCodeBtn')?.addEventListener('click', async () => {
  if (!activationCodeForCopy) return;
  try {
    await navigator.clipboard.writeText(activationCodeForCopy);
    activationCodeForCopy = '';
    document.getElementById('activationCodeValue').textContent = 'Copied — credential hidden';
    message('Credential copied. You can paste it manually or open WhatsApp to choose the matching employee.', 'activationCodeMessage', false);
  } catch {
    message('Copy was blocked by the browser. Select and copy the displayed code manually.', 'activationCodeMessage');
  }
});


document.getElementById('openActivationWhatsAppBtn')?.addEventListener('click', () => {
  if (!credentialForWhatsApp || !credentialEmployeeIdForWhatsApp) return;
  const isActivation = credentialTypeForWhatsApp === 'activation code';
  const shareText = isActivation
    ? 'Hello, your Safety Officer Guide activation code is: ' + credentialForWhatsApp +
      '. Employee ID: ' + credentialEmployeeIdForWhatsApp +
      '. It expires in 24 hours and can be used once. Please register using your Employee ID, this code and your own password.'
    : 'Hello, your temporary Safety Officer Guide password is: ' + credentialForWhatsApp +
      '. Employee ID: ' + credentialEmployeeIdForWhatsApp +
      '. Sign in with this temporary password and change it immediately in My Profile.';
  const employee = employeeCache.find(item => item.employee_id === credentialEmployeeIdForWhatsApp);
  const phone = String(employee?.contact_phone || '').replace(/[^0-9]/g, '');
  if (!/^9665[0-9]{8}$/.test(phone)) {
    message('Save a valid Saudi contact number for this employee first.', 'activationCodeMessage');
    return;
  }
  const whatsappUrl = 'https://wa.me/' + phone + '?text=' + encodeURIComponent(shareText);
  window.open(whatsappUrl, '_blank', 'noopener,noreferrer');
  credentialForWhatsApp = '';
  credentialEmployeeIdForWhatsApp = '';
  activationCodeForCopy = '';
  document.getElementById('openActivationWhatsAppBtn').hidden = true;
  document.getElementById('activationCodeValue').textContent = 'WhatsApp message prepared';
  message('WhatsApp was requested with a prepared message. Select the correct employee chat and press Send.', 'activationCodeMessage', false);
});
