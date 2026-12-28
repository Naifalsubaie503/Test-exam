const SESSION_KEY = 'hse_admin_access_token';
const config = window.HSE_CONFIG || {};
const url = String(config.supabaseUrl || '').replace(/\/$/, '');
const anonKey = config.supabaseAnonKey || '';
let accessToken = sessionStorage.getItem(SESSION_KEY);
let submissions = [];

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
  const email = document.getElementById('adminEmail').value.trim();
  const password = document.getElementById('adminPassword').value;
  try {
    const response = await fetch(`${url}/auth/v1/token?grant_type=password`, {
      method:'POST',
      headers:{apikey:anonKey,'Content-Type':'application/json'},
      body:JSON.stringify({email,password})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.msg || result.message || 'Login failed.');
    accessToken = result.access_token;
    sessionStorage.setItem(SESSION_KEY, accessToken);
    document.getElementById('adminPassword').value = '';
    showDashboard();
    await refresh();
  } catch (error) {
    message(error.message, 'loginMessage');
  }
}

function showDashboard() {
  document.getElementById('loginPanel').classList.add('hidden');
  document.getElementById('adminDashboard').classList.remove('hidden');
  updateQuestionStats();
}

if (accessToken && url && anonKey) {
  showDashboard();
  refresh();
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
async function refresh() {
  if (!accessToken) return;
  try {
    const result = await callAdmin('admin_results');
    submissions = result.submissions || [];
    renderSubmissions();
  } catch (error) {
    message(error.message, 'adminMessage');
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
    if (file && /\.(html?|html)/i.test(file.name)) {
      questions = parseHtmlQuestions(text,examId);
    } else {
      questions = JSON.parse(text);
    }
  } catch (error) {
    return message(error instanceof Error ? error.message : 'Could not parse the question file.', 'adminMessage');
  }
  const count = Array.isArray(questions) ? questions.length : 0;
  questions = normalizeQuestions(questions);
  if (count !== 100 || questions.length !== 100) {
    return message('Each exam requires exactly 100 valid multiple-choice questions. No questions were imported.', 'adminMessage');
  }
  try {
    await callAdmin('publish_questions', {examId,questions});
    updateQuestionStats(questions.length);
    message(`${questions.length} questions published.`, 'adminMessage', false);
  } catch (error) {
    message(error.message, 'adminMessage');
  }
});

function parseHtmlQuestions(html,examId='general') {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const cards = [...doc.querySelectorAll('.card')];
  const answers = cards.map(card => {
    const answer = card.querySelector('.answer p')?.textContent.trim();
    const question = card.querySelector('.qtext')?.textContent.trim();
    const section = card.closest('.section')?.dataset.section || '';
    return question && answer ? {section,question,answer} : null;
  }).filter(Boolean);
  if (examId === 'general') {
    const distractorPool = answers.map(item => item.answer).filter(Boolean);
    return answers.map((item,index) => {
      const wrong = [];
      for (let offset=1; wrong.length<3 && offset<=distractorPool.length; offset++) {
        const option = distractorPool[(index+offset)%distractorPool.length];
        if (option && option !== item.answer && !wrong.includes(option)) wrong.push(option);
      }
      const answer = Math.floor(Math.random()*4);
      const options = [];
      for (let i=0;i<4;i++) options.push(i===answer ? item.answer : wrong.shift() || 'None of the above');
      return {section:item.section,question:item.question,options,answer};
    });
  }
  const distractorSets = window.HSE_SCENARIO_DISTRACTORS;
  if (!Array.isArray(distractorSets) || distractorSets.length !== 100 || cards.length !== 100) {
    throw new Error('Scenario import needs the reviewed 100-question distractor set and all 100 source questions.');
  }
  return cards.map((card,index) => {
    const sourceQuestion = card.querySelector('.qtext')?.textContent.trim();
    const item = {
      section:card.closest('.section')?.dataset.section || '',
      question:sourceQuestion || '',
      answer:card.querySelector('.answer p')?.textContent.trim()
    };
    const distractors = distractorSets[index];
    if (
      Number(card.dataset.n) !== index + 1 ||
      !item.question ||
      !item.answer ||
      !Array.isArray(distractors) ||
      distractors.length !== 3 ||
      distractors.some(option => typeof option !== 'string' || !option.trim()) ||
      new Set(distractors.map(option => option.trim().toLowerCase())).size !== 3 ||
      distractors.some(option => option.trim().toLowerCase() === item.answer.toLowerCase())
    ) {
      throw new Error(`Scenario question ${index + 1} is incomplete or does not match its reviewed choices.`);
    }
    const answer = Math.floor(Math.random()*4);
    const options = [...distractors];
    options.splice(answer,0,item.answer);
    return {section:item.section,question:item.question,options,answer};
  });
}

function normalizeQuestions(input) {
  if (!Array.isArray(input)) return [];
  return input.filter(item => item && typeof item.question === 'string' && item.question.trim() &&
      Array.isArray(item.options) && item.options.length === 4 &&
      item.options.every(option => typeof option === 'string' && option.trim()) &&
      typeof item.answer === 'number' && Number.isInteger(item.answer))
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
    const value = row[field] == null ? '' : String(row[field]).replace(/"/g,'""');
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
