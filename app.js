const questions = [];
let answers = [];
let current = 0;
let candidate = null;
let submitting = false;
let accessToken = "";
let employeeProfile = null;
let activeAttemptId = null;
let progressSaveQueue = Promise.resolve();
let progressSaveError = false;
let bookmarkedQuestionIds = new Set();
let authClient = null;

const config = window.HSE_CONFIG || {};
const url = String(config.supabaseUrl || '').replace(/\/$/, '');
const anonKey = config.supabaseAnonKey || '';
const turnstileSiteKey = config.turnstileSiteKey || '';
let turnstileWidgetId = null;
let turnstileToken = null;
const examId = new URLSearchParams(location.search).get('exam');
const validExamId = examId === 'general' || examId === 'standard' || examId === 'scenario';
const examDetails = {
  general:{
    title:'General Construction HSE Exam',
    description:'Complete the full 100-question General Construction HSE examination. Pass mark: 60%.',
  },
  standard:{
    title:'STANDARD BASIC SAFETY',
    description:'Complete 25 randomized multiple-choice questions from the 100-question Standard Basic Safety bank. Pass mark: 60%.',
  },
  scenario:{
    title:'Construction HSE Scenario-Based Exam',
    description:'Complete 25 randomized scenario-based questions selected from the independent 100-question bank. Pass mark: 60%.',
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
  next:document.getElementById('nextBtn'),
  bookmark:document.getElementById('bookmarkQuestionBtn'),
  historyPanel:document.getElementById('examHistoryPanel'),
  historyList:document.getElementById('examHistoryList'),
  historySummary:document.getElementById('examHistorySummary')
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
    if (!response.ok) {
      if (Number.isInteger(payload.remainingEligible)) {
        throw new Error(`You have ${payload.remainingEligible} eligible questions remaining. At least 25 are required to start another attempt.`);
      }
      throw new Error(payload.error || 'Could not load the examination.');
    }
    const expectedQuestionCount = examId === 'general' ? 100 : 25;
    const adaptiveExam = examId === 'standard' || examId === 'scenario';
    if (
      payload.examId !== examId ||
      !Array.isArray(payload.questions) ||
      payload.questions.length !== expectedQuestionCount ||
      (adaptiveExam && (typeof payload.attemptId !== 'string' || !payload.attemptId)) ||
      payload.questions.some((item,index) =>
        item.position !== index + 1 ||
        typeof item.question !== 'string' ||
        !item.question.trim() ||
        !Array.isArray(item.options) ||
        item.options.length !== 4 ||
        item.options.some(option => typeof option !== 'string' || !option.trim()) ||
        new Set(item.options.map(option => option.trim().toLowerCase())).size !== 4 ||
        (adaptiveExam && (typeof item.questionId !== 'string' || !['basic','intermediate','advanced'].includes(item.difficulty)))
      )
    ) {
      throw new Error('The examination bank is incomplete or invalid. Please contact the administrator.');
    }
    questions.push(...payload.questions.map(item => ({
      ...item,
      questionId: item.questionId || String(item.position),
    })));
    answers = new Array(questions.length).fill(null);
    const generalAttemptKey = 'hse-general-active-attempt-' + (employeeProfile?.employee_id || 'employee');
    activeAttemptId = payload.attemptId || sessionStorage.getItem(generalAttemptKey) ||
      ('general-' + (window.crypto?.randomUUID?.() || Date.now()));
    if (!payload.attemptId) sessionStorage.setItem(generalAttemptKey, activeAttemptId);
    const saved = sessionStorage.getItem('hse-attempt-' + examId + '-' + activeAttemptId);
    const serverSaved = adaptiveExam && Array.isArray(payload.savedAnswers) && payload.savedAnswers.length === answers.length
      ? payload.savedAnswers : null;
    if (serverSaved && serverSaved.every(value => value === null || (Number.isInteger(value) && value >= 0 && value <= 3))) {
      answers = serverSaved.slice();
    }
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length === answers.length &&
            parsed.every(value => value === null || (Number.isInteger(value) && value >= 0 && value <= 3))) {
          answers = parsed;
        }
      } catch {
        sessionStorage.removeItem('hse-attempt-' + examId + '-' + activeAttemptId);
      }
    }
    if (employeeProfile?.employee_id) {
      const bookmarkKey = 'hse-exam-bookmarks-' + employeeProfile.employee_id + '-' + examId;
      try {
        bookmarkedQuestionIds = new Set(JSON.parse(localStorage.getItem(bookmarkKey) || '[]'));
      } catch {
        bookmarkedQuestionIds = new Set();
      }
    }
    document.getElementById('totalQuestions').textContent = questions.length;
    const progressNote = document.getElementById('examProgressNote');
    if (progressNote) progressNote.textContent = adaptiveExam
      ? 'Your answers are saved securely to your employee account as you progress.'
      : 'Your General exam answers are saved in this browser session. Your submitted result is saved to your employee record.';
    const modeNote = document.getElementById('examModeNote');
    if (modeNote) modeNote.textContent = examId === 'general'
      ? '100 questions · No time limit · Pass mark 60%'
      : '25 randomized questions · No time limit · Pass mark 60%';
    els.form.querySelector('button[type="submit"]').disabled = false;
    showStartMessage(`You have ${expectedQuestionCount} questions. ${adaptiveExam ? 'This attempt is linked to your employee account' : 'Your answers are saved in this browser session'} and has no time limit.`);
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
  els.questionSection.textContent = (item.section || 'General') + (item.difficulty ? ' · ' + item.difficulty : '');
  if (els.bookmark) {
    const saved = bookmarkedQuestionIds.has(item.questionId);
    els.bookmark.textContent = saved ? '★ Bookmarked' : '☆ Bookmark question';
    els.bookmark.setAttribute('aria-pressed', String(saved));
  }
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
      sessionStorage.setItem('hse-attempt-' + examId + '-' + activeAttemptId, JSON.stringify(answers));
      queueProgressSave();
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
      body:JSON.stringify({action:'submit',examId,candidate,answers,attemptId:activeAttemptId,turnstileToken:verifiedToken})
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
    sessionStorage.removeItem('hse-attempt-' + examId + '-' + activeAttemptId);
    if (examId === 'general' && employeeProfile?.employee_id) {
      sessionStorage.removeItem('hse-general-active-attempt-' + employeeProfile.employee_id);
    }
    if (examId === 'standard' || examId === 'scenario') {
      renderAnswerReview(Array.isArray(payload.review) ? payload.review : []);
    }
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


async function fetchExamHistory() {
  if (!employeeProfile || !els.historyPanel || !els.historyList) return;
  els.historyPanel.hidden = false;
  els.historyList.textContent = 'Loading your previous attempts…';
  try {
    const response = await fetch(`${url}/functions/v1/hse-exam`, {
      method:'POST',
      headers:{apikey:anonKey,Authorization:`Bearer ${accessToken}`,'Content-Type':'application/json'},
      body:JSON.stringify({action:'my_exam_history'})
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Could not load attempt history.');
    els.historyList.replaceChildren();
    const summary = payload.summary || {};
    if (els.historySummary) {
      els.historySummary.textContent = `Completed: ${summary.totalAttempts || 0} · Passed: ${summary.passed || 0} · Not passed: ${summary.notPassed || 0} · Average score: ${summary.averageScore == null ? '—' : summary.averageScore + '%'}`;
    }
    const attempts = Array.isArray(payload.attempts) ? payload.attempts : [];
    if (!attempts.length) {
      els.historyList.textContent = 'You have no previous attempts yet.';
      return;
    }
    attempts.forEach(item => {
      const row = document.createElement('article');
      row.className = 'exam-history-item';
      const name = document.createElement('strong');
      name.textContent = item.examId === 'general'
        ? 'General Construction HSE Exam'
        : item.examId === 'standard' ? 'Standard Basic Safety' : 'Scenario-Based Exam';
      const result = document.createElement('span');
      result.textContent = item.status === 'submitted'
        ? `${item.score}% · ${item.correct}/${item.total || (item.examId === 'general' ? 100 : 25)} · ${item.passed ? 'PASS' : 'NOT PASS'}`
        : 'IN PROGRESS · Saved attempt';
      const date = document.createElement('small');
      date.textContent = item.submitted_at ? new Date(item.submitted_at).toLocaleString() : new Date(item.started_at).toLocaleString();
      row.append(name,result,date);
      els.historyList.appendChild(row);
    });
  } catch (error) {
    els.historyList.textContent = error.message || 'Attempt history is unavailable.';
  }
}

function renderAnswerReview(items) {
  const section = document.getElementById('standardReview');
  const list = document.getElementById('standardReviewList');
  if (!section || !list) return;
  list.replaceChildren();
  if (!items.length) {
    section.hidden = true;
    return;
  }
  const heading = section.querySelector('h2');
  if (heading) heading.textContent = examId === 'standard' ? 'Standard Basic Safety — Answer Review' : 'Scenario Exam — Answer Review';
  items.forEach((item, index) => {
    const card = document.createElement('article');
    card.className = 'standard-review-item';
    const title = document.createElement('h3');
    title.textContent = 'Question ' + (index + 1);
    const question = document.createElement('p');
    question.textContent = item.question || '';
    const selected = document.createElement('p');
    selected.textContent = 'Your answer: ' +
      (Number.isInteger(item.selectedAnswer) ? item.options?.[item.selectedAnswer] || '—' : 'Not answered');
    const correct = document.createElement('p');
    correct.textContent = 'Correct answer: ' +
      (Number.isInteger(item.correctAnswer) ? item.options?.[item.correctAnswer] || '—' : 'Unavailable');
    const explanation = document.createElement('p');
    explanation.dir = 'rtl';
    explanation.style.textAlign = 'right';
    explanation.textContent = item.arabicExplanation || 'لا يوجد شرح متاح لهذا السؤال.';
    const optionExplain = document.createElement('div');
    const optionExplanations = item.optionExplanations || {};
    const optionParts = ['A','B','C','D'].map((letter,i) => {
      const p = document.createElement('p');
      p.textContent = letter + ': ' + (typeof optionExplanations[String(i)] === 'string' && optionExplanations[String(i)].trim()
        ? optionExplanations[String(i)] : 'لا يوجد شرح منفصل لهذا الخيار حتى الآن.');
      return p;
    });
    optionParts.forEach(p => optionExplain.appendChild(p));
    optionExplain.className = 'standard-option-explanations';
    const optionHeading = document.createElement('strong');
    optionHeading.textContent = 'Explanation for each option';
    optionExplain.prepend(optionHeading);
    optionExplain.hidden = !Object.values(optionExplanations).some(value => typeof value === 'string' && value.trim());
    const status = document.createElement('span');
    status.className = item.isCorrect ? 'review-correct' : 'review-incorrect';
    status.textContent = item.isCorrect ? 'CORRECT' : 'INCORRECT';
    card.append(title, status, question, selected, correct, explanation, optionExplain);
    if (Array.isArray(item.references) && item.references.length) {
      const refs = document.createElement('p');
      refs.className = 'standard-review-references';
      refs.textContent = 'References: ' + item.references.map(ref => {
        if (typeof ref === 'string') return ref;
        if (ref && typeof ref === 'object') return [ref.title, ref.reference, ref.name, ref.url].filter(Boolean).join(' — ');
        return '';
      }).filter(Boolean).join(' | ');
      card.appendChild(refs);
    }
    list.appendChild(card);
  });
  section.hidden = false;
}


function queueProgressSave() {
  if (!activeAttemptId || (examId !== 'standard' && examId !== 'scenario')) return;
  const snapshot = answers.slice();
  progressSaveQueue = progressSaveQueue.then(async () => {
    const response = await fetch(`${url}/functions/v1/hse-exam`, {
      method:'POST',
      headers:{
        apikey:anonKey,
        Authorization:`Bearer ${accessToken}`,
        'Content-Type':'application/json'
      },
      body:JSON.stringify({
        action:'save_progress',
        examId,
        attemptId:activeAttemptId,
        answers:snapshot
      })
    });
    const payload = await response.json();
    if (!response.ok || payload.saved !== true) {
      progressSaveError = true;
      els.examMessage.textContent = payload.error || 'Your latest answer could not be saved to your account. Check your connection before leaving the page.';
      return;
    }
    progressSaveError = false;
    els.examMessage.textContent = 'Progress saved to your employee account.';
  }).catch(() => {
    progressSaveError = true;
    els.examMessage.textContent = 'Your progress is saved on this device, but the server did not confirm the account backup. Check your connection before leaving the page.';
  });
}

if (els.bookmark) {
  els.bookmark.addEventListener('click', () => {
    const item = questions[current];
    if (!item || !employeeProfile?.employee_id || !examId) return;
    const id = item.questionId;
    if (bookmarkedQuestionIds.has(id)) bookmarkedQuestionIds.delete(id);
    else bookmarkedQuestionIds.add(id);
    const key = 'hse-exam-bookmarks-' + employeeProfile.employee_id + '-' + examId;
    localStorage.setItem(key, JSON.stringify([...bookmarkedQuestionIds]));
    renderQuestion();
  });
}

document.getElementById('loadExamHistoryBtn')?.addEventListener('click', fetchExamHistory);
document.getElementById('downloadResultBtn')?.addEventListener('click', () => window.print());
