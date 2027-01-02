const questions = [];
let answers = [];
let current = 0;
let candidate = null;
let submitting = false;
let accessToken = "";
let employeeProfile = null;
let authClient = null;

const config = window.HSE_CONFIG || {};
const url = String(config.supabaseUrl || '').replace(/\/$/, '');
const anonKey = config.supabaseAnonKey || '';
const turnstileSiteKey = config.turnstileSiteKey || '';
let turnstileWidgetId = null;
let turnstileToken = null;
const examId = new URLSearchParams(location.search).get('exam');
const validExamId = examId === 'general' || examId === 'scenario' || examId === 'standard';
const expectedQuestionCount = examId === 'standard' ? 25 : 100;
let attemptId = null;
const examDetails = {
  general:{
    title:'General Construction HSE Exam',
    description:'Answer 100 multiple-choice questions on general construction HSE.',
  },
  scenario:{
    title:'Construction HSE Scenario-Based Exam',
    description:'Choose the best response to 100 practical construction HSE scenarios.',
  },
  standard:{
    title:'Standard Basic Safety Exam',
    description:'Answer 25 randomly selected questions from the Standard Basic Safety question bank. Pass mark: 60%.',
  },
};
const els = {
  examSelect:document.getElementById('examSelectView'),
  welcome:document.getElementById('welcomeView'),
  exam:document.getElementById('examView'),
  result:document.getElementById('resultView'),
  form:document.getElementById('studentForm'),
  startMessage:document.getElementById('startMessage'),
  examMessage:document.getElementById('examMessage'),
  securityVerification:document.getElementById('securityVerification'),
  questionText:document.getElementById('questionText'),
  options:document.getElementById('options'),
  questionNumber:document.getElementById('questionNumber'),
  questionSection:document.getElementById('questionSection'),
  questionMap:document.getElementById('questionMap'),
  progressBar:document.getElementById('progressBar'),
  progressValue:document.getElementById('progressValue'),
  prev:document.getElementById('prevBtn'),
  next:document.getElementById('nextBtn')
};

document.getElementById('totalQuestions').textContent = '—';
if (validExamId) {
  els.examSelect.hidden = true;
  els.welcome.hidden = false;
  document.getElementById('examTitle').textContent = examDetails[examId].title;
  document.getElementById('examDescription').textContent = examDetails[examId].description;
  document.title = examDetails[examId].title;
  initializeEmployeeExam();
}

async function initializeEmployeeExam() {
  try {
    if (!window.supabase) throw new Error("The secure sign-in service is unavailable.");
    authClient = window.supabase.createClient(url, anonKey, {
      auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false, storage: window.sessionStorage }
    });
    const { data, error } = await authClient.auth.getSession();
    if (error || !data.session?.access_token) {
      location.replace("/login.html?next=" + encodeURIComponent(location.pathname + location.search));
      return;
    }
    accessToken = data.session.access_token;
    authClient.auth.onAuthStateChange((event, session) => {
      if (event === "TOKEN_REFRESHED" && session?.access_token) {
        accessToken = session.access_token;
        setTimeout(() => fetch("/api/session", {
          method: "POST",
          headers: { Authorization: "Bearer " + accessToken },
          credentials: "same-origin"
        }), 0);
      }
    });
    const sessionResponse = await fetch("/api/session", {
      method: "POST",
      headers: { Authorization: "Bearer " + accessToken },
      credentials: "same-origin"
    });
    if (!sessionResponse.ok) throw new Error("Your employee account is not authorized to take this examination.");

    const profileResponse = await fetch(`${url}/functions/v1/hse-identity`, {
      method: "POST",
      headers: { apikey: anonKey, Authorization: "Bearer " + accessToken, "Content-Type": "application/json" },
      body: JSON.stringify({ action: "my_profile" })
    });
    const profileResult = await profileResponse.json();
    if (!profileResponse.ok || !profileResult.profile) {
      throw new Error(profileResult.error || "Your employee profile could not be loaded.");
    }
    employeeProfile = profileResult.profile;
    const nameInput = document.getElementById("studentName");
    const idInput = document.getElementById("studentId");
    nameInput.value = employeeProfile.full_name;
    idInput.value = employeeProfile.employee_id;
    nameInput.readOnly = true;
    idInput.readOnly = true;
    nameInput.setAttribute("aria-readonly", "true");
    idInput.setAttribute("aria-readonly", "true");
    await loadQuestions();
  } catch (error) {
    showStartMessage(error instanceof Error ? error.message : "Employee verification failed.");
  }
}

async function loadQuestions() {
  if (!url || !anonKey) {
    showStartMessage('The examination is not configured yet. Please contact the administrator.');
    return;
  }
  try {
    const response = await fetch(`${url}/functions/v1/hse-exam?action=questions&examId=${examId}`, {
      headers:{apikey:anonKey,Authorization:`Bearer ${accessToken}`}
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Could not load the examination.');
    if (
      payload.examId !== examId ||
      !Array.isArray(payload.questions) ||
      payload.questions.length !== expectedQuestionCount ||
      (examId === 'standard' && (typeof payload.attemptId !== 'string' || !payload.attemptId)) ||
      payload.questions.some((item,index) =>
        item.position !== index + 1 ||
        typeof item.question !== 'string' ||
        !item.question.trim() ||
        !Array.isArray(item.options) ||
        item.options.length !== 4 ||
        item.options.some(option => typeof option !== 'string' || !option.trim()) ||
        new Set(item.options.map(option => option.trim().toLowerCase())).size !== 4
      )
    ) {
      throw new Error('The examination bank is incomplete or invalid. Please contact the administrator.');
    }
    if (examId === 'standard') attemptId = payload.attemptId;
    questions.push(...payload.questions);
    answers = new Array(questions.length).fill(null);
    document.getElementById('totalQuestions').textContent = questions.length;
    els.form.querySelector('button[type="submit"]').disabled = false;
    showStartMessage('');
  } catch (error) {
    showStartMessage(`Unable to load the examination: ${error.message}`);
  }
}

els.form.querySelector('button[type="submit"]').disabled = true;
els.form.addEventListener('submit', event => {
  event.preventDefault();
  if (!questions.length) {
    showStartMessage('The examination is unavailable until it is configured.');
    return;
  }
  candidate = {
    name:employeeProfile?.full_name || document.getElementById('studentName').value.trim(),
    studentId:employeeProfile?.employee_id || document.getElementById('studentId').value.trim(),
    department:document.getElementById('studentDept').value.trim(),
    email:document.getElementById('studentEmail').value.trim()
  };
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
    button.addEventListener('click', () => {
      current = index;
      renderQuestion();
    });
    els.questionMap.appendChild(button);
  });
  updateProgress();
}

function updateProgress() {
  const completed = answers.filter(value => value !== null).length;
  const percent = Math.round(completed / questions.length * 100);
  els.progressBar.style.width = `${percent}%`;
  els.progressValue.textContent = `${percent}%`;
  [...els.questionMap.children].forEach((button,index) => {
    button.className = [
      index === current ? 'current' : '',
      answers[index] !== null ? 'answered' : ''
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
    label.className = `option${answers[current] === index ? ' selected' : ''}`;
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = 'answer';
    input.value = String(index);
    input.checked = answers[current] === index;
    const value = document.createElement('span');
    value.textContent = text;
    const letter = document.createElement('strong');
    letter.className = 'option-letter';
    letter.textContent = String.fromCharCode(65 + index);
    input.addEventListener('change', () => {
      answers[current] = index;
      renderQuestion();
      updateProgress();
    });
    label.append(input,letter,value);
    els.options.appendChild(label);
  });
  els.prev.disabled = current === 0;
  els.next.textContent = current === questions.length - 1 ? 'Submit examination' : 'Next';
  updateProgress();
}

els.prev.addEventListener('click', () => {
  if (current > 0) {
    current--;
    renderQuestion();
  }
});

els.next.addEventListener('click', () => {
  if (current < questions.length - 1) {
    current++;
    renderQuestion();
  } else {
    submitExam();
  }
});

async function submitExam() {
  if (submitting) return;
  const unanswered = answers.filter(value => value === null).length;
  if (unanswered && !confirm(`You have ${unanswered} unanswered question(s). Submit anyway?`)) return;

  // Fail closed: submissions must have a configured, server-verified Turnstile token.
  if (!turnstileToken) {
    if (!turnstileSiteKey) {
      els.examMessage.textContent = 'Human verification is not configured yet. Please contact the administrator.';
      return;
    }
    if (!window.turnstile) {
      els.examMessage.textContent = 'Security verification is loading or unavailable. Please refresh the page and try again.';
      return;
    }
    els.securityVerification.hidden = false;
    if (turnstileWidgetId === null) {
      turnstileWidgetId = window.turnstile.render('#turnstileWidget', {
        sitekey: turnstileSiteKey,
        action: 'hse_exam_submit',
        callback: token => {
          turnstileToken = token;
          els.examMessage.textContent = 'Human verification complete. Select Submit examination again.';
        },
        'expired-callback': () => {
          turnstileToken = null;
          els.examMessage.textContent = 'The security check expired. Please complete it again.';
        },
        'error-callback': () => {
          turnstileToken = null;
          els.examMessage.textContent = 'The security check could not be completed. Please refresh the challenge.';
        }
      });
    } else {
      window.turnstile.reset(turnstileWidgetId);
    }
    els.examMessage.textContent = 'Complete the security check, then select Submit examination again.';
    return;
  }

  const verifiedToken = turnstileToken;
  turnstileToken = null;
  submitting = true;
  els.next.disabled = true;
  try {
    const response = await fetch(`${url}/functions/v1/hse-exam`, {
      method:'POST',
      headers:{
        apikey:anonKey,
        Authorization:`Bearer ${accessToken}`,
        'Content-Type':'application/json'
      },
      body:JSON.stringify({action:'submit',examId,candidate,answers,turnstileToken:verifiedToken,attemptId:examId === 'standard' ? attemptId : undefined})
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Submission failed.');
    if (
      payload.submitted !== true ||
      !Number.isInteger(payload.score) ||
      payload.score < 0 ||
      payload.score > 100 ||
      !Number.isInteger(payload.correct) ||
      payload.correct < 0 ||
      payload.correct > questions.length ||
      payload.total !== questions.length ||
      typeof payload.passed !== 'boolean'
    ) {
      throw new Error('The server did not return a valid result. Contact the administrator before retrying.');
    }
    const passed = payload.passed;
    document.getElementById('resultStatus').textContent = passed ? '✓' : '×';
    document.getElementById('resultStatus').classList.toggle('failed', !passed);
    document.getElementById('resultTitle').textContent = passed ? 'Examination passed' : 'Examination not passed';
    document.getElementById('resultScore').textContent = `${payload.score}%`;
    document.getElementById('resultCorrect').textContent = `${payload.correct} / ${payload.total} correct`;
    document.getElementById('resultPassStatus').textContent = passed
      ? 'PASS — the required score is 60%.'
      : 'NOT PASS — the required score is 60%.';
    els.exam.hidden = true;
    els.result.hidden = false;
  } catch (error) {
    els.examMessage.textContent = `Submission failed: ${error.message}. Your answers are still on this page; please retry the security check before submitting again.`;
    if (window.turnstile && turnstileWidgetId !== null) window.turnstile.reset(turnstileWidgetId);
    turnstileToken = null;
  } finally {
    submitting = false;
    els.next.disabled = false;
  }
}

function showStartMessage(text) {
  els.startMessage.textContent = text;
}

 
// Guide homepage: lightweight client-side search across visible guide modules.
(function initGuideSearch() {
  const search = document.getElementById('guideSearch');
  const clear = document.getElementById('clearGuideSearch');
  const count = document.getElementById('guideSearchCount');
  const empty = document.getElementById('guideSearchEmpty');
  const cards = [...document.querySelectorAll('[data-guide-card]')];
  if (!search || !clear || !count || !empty || !cards.length) return;

  function applySearch() {
    const term = search.value.trim().toLowerCase();
    let shown = 0;
    cards.forEach(card => {
      const haystack = (card.textContent + ' ' + (card.dataset.search || '')).toLowerCase();
      const match = !term || haystack.includes(term);
      card.hidden = !match;
      if (match) shown++;
      if (!match && card.tagName === 'DETAILS') card.open = false;
    });
    count.textContent = term
      ? 'Showing ' + shown + ' of ' + cards.length + ' matching guide modules'
      : 'Showing all guide modules';
    empty.hidden = shown !== 0;
  }

  search.addEventListener('input', applySearch);
  clear.addEventListener('click', () => {
    search.value = '';
    applySearch();
    search.focus();
  });
  applySearch();
})();
