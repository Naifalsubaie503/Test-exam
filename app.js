const STORAGE_CONFIG = 'hse_supabase_config_v1';
const STORAGE_QUESTIONS = 'hse_question_bank_v1';
const STORAGE_SUBMISSION = 'hse_latest_submission_v1';

const sampleQuestions = [
  {section:"HSE Fundamentals", question:"What is the main purpose of Health, Safety and Environment (HSE)?",
   options:["To increase production regardless of risk","To prevent injury, ill health, property damage and environmental harm","To document incidents only","To replace legal requirements"], answer:1},
  {section:"HSE Fundamentals", question:"What is the difference between a hazard and a risk?",
   options:["They have the same meaning","A hazard is the cost and risk is the date","A hazard can cause harm; risk is the likelihood and severity of that harm","Risk is a physical source and hazard is probability"], answer:2},
  {section:"Work Permits", question:"What should a Permit Receiver verify before work starts?",
   options:["Only the permit expiration date","The exact task and location, hazards, controls, isolations and site conditions","The name of the project manager","The number of workers only"], answer:1},
  {section:"Work at Height", question:"At what fall hazard does the Saudi Aramco CSM require fall-arrest equipment?",
   options:["At 1.8 m (6 ft) or greater","Only at 3 m","Only on scaffolds","Only after an incident"], answer:0},
  {section:"Confined Space", question:"What must be kept at the confined-space entrance?",
   options:["A supervisor not assigned to the task","A standby person who monitors entrants","A visitor","No person, to keep the entrance clear"], answer:1},
  {section:"Excavation", question:"Why must underground utilities be located before digging?",
   options:["To reduce paperwork","To prevent strikes that may cause injury or service disruption","To identify property ownership","To determine the route for concrete trucks"], answer:1},
  {section:"Lifting", question:"Can workers stand or walk under a suspended load?",
   options:["Yes, if the crane has a load chart","Yes, for quick access","No; the exclusion zone must remain clear","Only if wearing a helmet"], answer:2},
  {section:"Fire Prevention", question:"What are the three elements of the fire triangle?",
   options:["Heat, fuel and oxygen","Water, fuel and foam","Smoke, fuel and oxygen","Heat, water and sparks"], answer:0},
  {section:"Electrical Safety", question:"What should be done with damaged electrical cables?",
   options:["Repair them with tape and continue","Leave them in place until shutdown","Remove from service and report for authorized repair or replacement","Use only at low voltage"], answer:2},
  {section:"Emergency Response", question:"What is the first priority after an injured worker is found?",
   options:["Move the worker immediately","Take photographs","Make the scene safe and summon trained emergency support","Continue the task"], answer:2}
];

const els = {
  welcome:document.getElementById('welcomeView'), exam:document.getElementById('examView'),
  result:document.getElementById('resultView'),
  form:document.getElementById('studentForm'), startMessage:document.getElementById('startMessage'),
  questionText:document.getElementById('questionText'), options:document.getElementById('options'),
  questionNumber:document.getElementById('questionNumber'), questionSection:document.getElementById('questionSection'),
  questionMap:document.getElementById('questionMap'), progressBar:document.getElementById('progressBar'),
  progressValue:document.getElementById('progressValue'), prev:document.getElementById('prevBtn'),
  next:document.getElementById('nextBtn')
};

let questions = loadQuestions();
let answers = [];
let current = 0;
let candidate = null;
let submitted = false;

document.getElementById('totalQuestions').textContent = questions.length;

initQuestions();

async function initQuestions() {
  const supabase = loadSupabase();
  if (!supabase) return;
  try {
    const {data,error} = await supabase
      .from('hse_questions')
      .select('position, section, question, options, answer')
      .order('position', {ascending:true});
    if (error) throw error;
    if (Array.isArray(data) && data.length) {
      questions = data.map(item => ({
        section:item.section,
        question:item.question,
        options:item.options,
        answer:item.answer
      }));
      answers = new Array(questions.length).fill(null);
      document.getElementById('totalQuestions').textContent = questions.length;
    }
  } catch (error) {
    console.warn('Remote question bank unavailable; using local questions.', error);
  }
}

function loadQuestions() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_QUESTIONS));
    if (Array.isArray(saved) && saved.length) return saved;
  } catch (_) {}
  return sampleQuestions;
}

function loadSupabase() {
  try {
    const config = JSON.parse(localStorage.getItem(STORAGE_CONFIG));
    if (config?.url && config?.anonKey) {
      const url = config.url.replace(/\/$/, '');
      const key = config.anonKey;
      return {
        from(table) {
          return {
            async insert(row) {
              const response = await fetch(`${url}/rest/v1/${table}`, {
                method:'POST',
                headers:{
                  apikey:key,
                  Authorization:`Bearer ${key}`,
                  'Content-Type':'application/json',
                  Prefer:'return=minimal'
                },
                body:JSON.stringify(row)
              });
              if (!response.ok) throw new Error(await response.text());
              return {data:null,error:null};
            },
            select(columns='*') {
              return {
                async order(column, options={}) {
                  const direction = options.ascending === false ? 'desc':'asc';
                  const response = await fetch(`${url}/rest/v1/${table}?select=${encodeURIComponent(columns)}&order=${encodeURIComponent(column)}.${direction}`, {
                    headers:{apikey:key, Authorization:`Bearer ${key}`}
                  });
                  if (!response.ok) throw new Error(await response.text());
                  return {data:await response.json(),error:null};
                }
              };
            }
          };
        }
      };
    }
  } catch (_) {}
  return null;
}

els.form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const name = document.getElementById('studentName').value.trim();
  const studentId = document.getElementById('studentId').value.trim();
  if (!name || !studentId) return;
  candidate = {
    name,
    studentId,
    department:document.getElementById('studentDept').value.trim(),
    email:document.getElementById('studentEmail').value.trim()
  };
  answers = new Array(questions.length).fill(null);
  els.welcome.hidden = true;
  els.exam.hidden = false;
  renderMap();
  renderQuestion();
});

function renderMap() {
  els.questionMap.innerHTML = '';
  questions.forEach((_, index) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = String(index + 1).padStart(2, '0');
    button.className = [
      index === current ? 'current':'',
      answers[index] !== null ? 'answered':''
    ].join(' ');
    button.addEventListener('click', () => { current = index; renderQuestion(); });
    els.questionMap.appendChild(button);
  });
  updateProgress();
}

function updateProgress() {
  const answered = answers.filter(value => value !== null).length;
  const percent = Math.round(answered / questions.length * 100);
  els.progressBar.style.width = percent + '%';
  els.progressValue.textContent = percent + '%';
  [...els.questionMap.children].forEach((button,index) => {
    button.className = [
      index === current ? 'current':'',
      answers[index] !== null ? 'answered':''
    ].join(' ');
  });
}

function renderQuestion() {
  const item = questions[current];
  els.questionText.textContent = item.question;
  els.questionSection.textContent = item.section || 'General';
  els.questionNumber.textContent = `Question ${current + 1} of ${questions.length}`;
  els.options.innerHTML = '';
  item.options.forEach((text,index) => {
    const label = document.createElement('label');
    label.className = 'option' + (answers[current] === index ? ' selected':'');
    label.innerHTML = `<input type="radio" name="answer" value="${index}" ${answers[current] === index ? 'checked':''}><span>${escapeHtml(text)}</span>`;
    label.querySelector('input').addEventListener('change', () => {
      answers[current] = index;
      renderQuestion();
      renderMap();
    });
    els.options.appendChild(label);
  });
  els.prev.disabled = current === 0;
  els.next.textContent = current === questions.length - 1 ? 'Submit examination' : 'Next';
  updateProgress();
}

els.prev.addEventListener('click', () => {
  if (current > 0) { current--; renderQuestion(); renderMap(); }
});

els.next.addEventListener('click', () => {
  if (current < questions.length - 1) {
    current++;
    renderQuestion();
  } else {
    submitExam(false);
  }
});

async function submitExam(autoSubmitted) {
  if (submitted) return;
  const unanswered = answers.filter(value => value === null).length;
  if (!autoSubmitted && unanswered) {
    const confirmed = confirm(`You have ${unanswered} unanswered question(s). Submit anyway?`);
    if (!confirmed) return;
  }
  submitted = true;
  els.exam.hidden = true;
  els.result.hidden = false;

  let correct = 0;
  questions.forEach((item,index) => {
    if (answers[index] === item.answer) correct++;
  });
  const percent = Math.round(correct / questions.length * 100);
  const passed = percent >= 70;
  const status = document.getElementById('resultStatus');
  status.textContent = passed ? '✓' : '×';
  status.className = 'result-status' + (passed ? '' : ' failed');
  document.getElementById('resultTitle').textContent = passed ? 'Congratulations' : 'Examination complete';
  document.getElementById('resultScore').textContent = percent + '%';
  document.getElementById('resultCorrect').textContent = `${correct} of ${questions.length} correct`;
  document.getElementById('resultDetails').innerHTML =
    `<div><strong>${passed ? 'PASS':'NOT PASS'}</strong><br><small>Result</span></small></div>` +
    `<div><strong>${questions.length - unanswered}</strong><br><small>Answered</small></div>` +
    `<div><strong>${unanswered}</strong><br><small>Unanswered</small></div>`;

  const submission = {
    candidate,
    score:percent,
    correct,
    total:questions.length,
    unanswered,
    passed,
    submittedAt:new Date().toISOString(),
    answers
  };
  localStorage.setItem(STORAGE_SUBMISSION, JSON.stringify(submission));
  buildReview();

  const supabase = loadSupabase();
  if (supabase) {
    try {
      await supabase.from('hse_submissions').insert({
        candidate_name:candidate.name,
        student_id:candidate.studentId,
        department:candidate.department,
        email:candidate.email,
        score:percent,
        correct,
        total:questions.length,
        unanswered,
        passed,
        answers
      });
    } catch (error) {
      console.error('Submission could not be saved remotely', error);
    }
  }
}

function buildReview() {
  const review = document.getElementById('reviewView');
  review.innerHTML = '<h2>Answer review</h2>' + questions.map((item,index) => {
    const chosen = answers[index];
    const correct = chosen === item.answer;
    return `<div class="review-item ${correct?'correct':'incorrect'}">
      <strong>Q${index + 1}. ${escapeHtml(item.question)}</strong>
      <p>Your answer: ${chosen === null ? 'Not answered' : escapeHtml(item.options[chosen])}</p>
      ${correct ? '' : `<p>Correct answer: ${escapeHtml(item.options[item.answer])}</p>`}
      <span class="answer-result">${correct?'Correct':'Incorrect'}</span>
    </div>`;
  }).join('');
}

document.getElementById('reviewBtn').addEventListener('click', () => {
  const review = document.getElementById('reviewView');
  review.hidden = !review.hidden;
  document.getElementById('reviewBtn').textContent = review.hidden ? 'Review answers' : 'Hide review';
});

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#039;'
  })[char]);
}
