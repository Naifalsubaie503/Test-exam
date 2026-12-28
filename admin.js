const CONFIG_KEY = 'hse_supabase_config_v1';
const QUESTIONS_KEY = 'hse_question_bank_v1';
let supabase = null;
let submissions = [];

function createRestClient(url, anonKey) {
  url = url.replace(/\/$/, '');
  let session = null;
  try { session = JSON.parse(localStorage.getItem('hse_admin_session_v1')); } catch (_) {}
  function headers(extra={}) {
    const token = session?.access_token || anonKey;
    return Object.assign({apikey:anonKey,Authorization:`Bearer ${token}`}, extra);
  }
  return {
    auth:{
      async signInWithPassword({email,password}) {
        const response = await fetch(`${url}/auth/v1/token?grant_type=password`, {
          method:'POST',
          headers:{apikey:anonKey,'Content-Type':'application/json'},
          body:JSON.stringify({email,password})
        });
        const data = await response.json();
        if (!response.ok) return {error:{message:data.msg || data.message || 'Login failed'}};
        session = data;
        localStorage.setItem('hse_admin_session_v1', JSON.stringify(session));
        return {data:{session},error:null};
      },
      async getSession() {
        return {data:{session}};
      },
      async signOut() {
        session = null;
        localStorage.removeItem('hse_admin_session_v1');
      }
    },
    from(table) {
      return {
        async delete() {
          const response = await fetch(`${url}/rest/v1/${table}?position=gte.1`, {
            method:'DELETE',
            headers:headers()
          });
          if (!response.ok) return {error:{message:await response.text()}};
          return {error:null};
        },
        deleteChain() {
          return this.delete();
        },
        async insert(rows) {
          const response = await fetch(`${url}/rest/v1/${table}`, {
            method:'POST',
            headers:headers({'Content-Type':'application/json',Prefer:'return=minimal'}),
            body:JSON.stringify(rows)
          });
          if (!response.ok) return {error:{message:await response.text()}};
          return {error:null};
        },
        select(columns='*') {
          return {
            async order(column, options={}) {
              const direction = options.ascending === false ? 'desc':'asc';
              const response = await fetch(`${url}/rest/v1/${table}?select=${encodeURIComponent(columns)}&order=${encodeURIComponent(column)}.${direction}`, {
                headers:headers()
              });
              if (!response.ok) return {data:null,error:{message:await response.text()}};
              return {data:await response.json(),error:null};
            }
          };
        }
      };
    }
  };
}

const urlInput = document.getElementById('supabaseUrl');
const keyInput = document.getElementById('supabaseKey');
try {
  const config = JSON.parse(localStorage.getItem(CONFIG_KEY));
  if (config) {
    urlInput.value = config.url || '';
    keyInput.value = config.anonKey || '';
  }
} catch (_) {}

document.getElementById('saveConfigBtn').addEventListener('click', () => {
  const url = urlInput.value.trim().replace(/\/$/, '');
  const anonKey = keyInput.value.trim();
  if (!url || !anonKey) return message('Enter both Supabase values.', 'adminMessage');
  localStorage.setItem(CONFIG_KEY, JSON.stringify({url, anonKey}));
  supabase = createRestClient(url, anonKey);
  message('Connection saved.', 'adminMessage', false);
});

document.getElementById('loginBtn').addEventListener('click', login);
document.getElementById('adminPassword').addEventListener('keydown', event => {
  if (event.key === 'Enter') login();
});

async function login() {
  ensureSupabase();
  if (!supabase) return message('Save the Supabase connection first.', 'loginMessage');
  const email = document.getElementById('adminEmail').value.trim();
  const password = document.getElementById('adminPassword').value;
  const {error} = await supabase.auth.signInWithPassword({email,password});
  if (error) return message(error.message, 'loginMessage');
  showDashboard();
  refresh();
}

async function showDashboard() {
  document.getElementById('loginPanel').classList.add('hidden');
  document.getElementById('adminDashboard').classList.remove('hidden');
  updateQuestionStats();
}

async function ensureSupabase() {
  if (supabase) return;
  try {
    const config = JSON.parse(localStorage.getItem(CONFIG_KEY));
    if (config?.url && config?.anonKey) {
      supabase = createRestClient(config.url, config.anonKey);
      const {data:{session}} = await supabase.auth.getSession();
      if (session) showDashboard();
    }
  } catch (_) {}
}
ensureSupabase();

document.getElementById('signOutBtn').addEventListener('click', async () => {
  if (supabase) await supabase.auth.signOut();
  location.reload();
});

document.getElementById('refreshBtn').addEventListener('click', refresh);
async function refresh() {
  ensureSupabase();
  if (!supabase) return;
  const {data,error} = await supabase
    .from('hse_submissions')
    .select('*')
    .order('submitted_at', {ascending:false});
  if (error) return message(error.message, 'adminMessage');
  submissions = data || [];
  renderSubmissions();
}

function renderSubmissions() {
  const body = document.getElementById('submissionRows');
  body.innerHTML = submissions.length ? submissions.map(row => `
    <tr>
      <td>${escapeHtml(row.candidate_name || '')}</td>
      <td>${escapeHtml(row.student_id || '')}</td>
      <td>${escapeHtml(row.department || '')}</td>
      <td><strong>${row.score}%</strong></td>
      <td>${row.correct}/${row.total}</td>
      <td class="${row.passed?'pass':'fail'}">${row.passed?'PASS':'NOT PASS'}</td>
      <td>${formatDate(row.submitted_at)}</td>
    </tr>`).join('') : '<tr><td colspan="7">No submissions yet</td></tr>';
  document.getElementById('statAttempts').textContent = submissions.length;
  document.getElementById('statPass').textContent = submissions.filter(row => row.passed).length;
  const average = submissions.length ? Math.round(submissions.reduce((sum,row)=>sum + Number(row.score || 0),0)/submissions.length) : 0;
  document.getElementById('statAverage').textContent = average + '%';
}

document.getElementById('importBtn').addEventListener('click', async () => {
  const file = document.getElementById('questionFile').files[0];
  let text = document.getElementById('questionJson').value.trim();
  if (file) text = await file.text();
  if (!text) return message('Choose a file or paste JSON.', 'adminMessage');
  let questions;
  if (file && /\.(html?|html)/i.test(file.name)) questions = parseHtmlQuestions(text);
  else {
    try { questions = JSON.parse(text); } catch (_) { return message('Invalid JSON.', 'adminMessage'); }
  }
  questions = normalizeQuestions(questions);
  if (!questions.length) return message('No valid multiple-choice questions found.', 'adminMessage');
  localStorage.setItem(QUESTIONS_KEY, JSON.stringify(questions));
  try {
    await publishQuestions(questions);
  } catch (error) {
    return message(error.message || 'Questions were saved locally but could not be published.', 'adminMessage');
  }
  updateQuestionStats();
  message(`${questions.length} questions imported successfully.`, 'adminMessage', false);
});

async function publishQuestions(questions) {
  ensureSupabase();
  if (!supabase) return;
  const {data:{session}} = await supabase.auth.getSession();
  if (!session) return;
  const rows = questions.map((item,index) => ({
    position:index + 1,
    section:item.section,
    question:item.question,
    options:item.options,
    answer:item.answer
  }));
  const {error:deleteError} = await supabase.from('hse_questions').delete();
  if (deleteError) throw deleteError;
  const {error:insertError} = await supabase.from('hse_questions').insert(rows);
  if (insertError) throw insertError;
}

document.getElementById('clearBtn').addEventListener('click', () => {
  localStorage.removeItem(QUESTIONS_KEY);
  updateQuestionStats();
  message('Student page restored to demo questions.', 'adminMessage', false);
});

function parseHtmlQuestions(html) {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const cards = [...doc.querySelectorAll('.card')];
  const answers = cards.map(card => {
    const answer = card.querySelector('.answer p')?.textContent.trim();
    const question = card.querySelector('.qtext')?.textContent.trim();
    const section = card.closest('.section')?.dataset.section || '';
    return question && answer ? {section,question,answer} : null;
  }).filter(Boolean);
  const distractorPool = answers.map(item => item.answer).filter(Boolean);
  return answers.map((item,index) => {
    const wrong = [];
    for (let offset = 1; wrong.length < 3 && offset <= distractorPool.length; offset++) {
      const candidate = distractorPool[(index + offset) % distractorPool.length];
      if (candidate && candidate !== item.answer && !wrong.includes(candidate)) wrong.push(candidate);
    }
    const positions = [0,1,2,3];
    for (let i=positions.length-1;i>0;i--) {
      const j=Math.floor(Math.random()*(i+1));
      [positions[i],positions[j]]=[positions[j],positions[i]];
    }
    const answer = Math.floor(Math.random()*4);
    const options = positions.map(position => position === answer ? item.answer : wrong.shift() || 'None of the above');
    return {section:item.section,question:item.question,options,answer};
  });
}

function normalizeQuestions(input) {
  return input.filter(item => item && item.question && Array.isArray(item.options) && item.options.length >= 2)
    .map(item => ({
      section:String(item.section || 'General'),
      question:String(item.question),
      options:item.options.map(String),
      answer:Number.isInteger(item.answer) ? item.answer : 0
    }))
    .filter(item => item.answer >= 0 && item.answer < item.options.length);
}

function updateQuestionStats() {
  let count = 10;
  try {
    const saved = JSON.parse(localStorage.getItem(QUESTIONS_KEY));
    if (Array.isArray(saved)) count = saved.length;
  } catch (_) {}
  document.getElementById('statBank').textContent = count;
}
updateQuestionStats();

document.getElementById('exportBtn').addEventListener('click', () => {
  if (!submissions.length) return;
  const fields = ['candidate_name','student_id','department','email','score','correct','total','unanswered','passed','submitted_at'];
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
function message(text,id, isError=true) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.style.color = isError ? 'var(--danger)' : 'var(--success)';
}
