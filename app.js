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
let attemptStorageKey = "";
let bookmarkedPositions = new Set();
let progressSaveTimer = null;
let progressSaveInFlight = Promise.resolve();
const examId = new URLSearchParams(location.search).get('exam');
const validExamId = examId === 'general' || examId === 'scenario' || examId === 'standard';
const expectedQuestionCount = 25;
let attemptId = null;
const examDetails = {
  general:{
    title:'General Construction HSE Exam',
    description:'Answer 25 randomly selected multiple-choice questions from the General Construction HSE bank. Pass mark: 60%.',
  },
  scenario:{
    title:'Construction HSE Scenario-Based Exam',
    description:'Choose the best responses to 25 randomly selected practical construction HSE scenarios. Pass mark: 60%.',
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
  bookmark:document.getElementById('bookmarkBtn'),
  sectionAnalysis:document.getElementById('sectionAnalysis'),
  questionReview:document.getElementById('questionReview'),
  wrongAnswers:document.getElementById('wrongAnswersBtn'),
  printResult:document.getElementById('printResultBtn'),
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
    attemptStorageKey = `hse:active-attempt:${employeeProfile.employee_id}:${examId}:${new URLSearchParams(location.search).get('mode') === 'wrong' ? 'wrong' : 'practice'}`;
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
    const headers = { apikey:anonKey, Authorization:`Bearer ${accessToken}` };
    const mode = new URLSearchParams(location.search).get('mode') === 'wrong' ? 'wrong' : 'practice';
    const storedAttemptId = localStorage.getItem(attemptStorageKey);
    let payload = null;

    if (storedAttemptId) {
      const resumeUrl = new URL(`${url}/functions/v1/hse-exam`);
      resumeUrl.searchParams.set('action', 'resume');
      resumeUrl.searchParams.set('examId', examId);
      resumeUrl.searchParams.set('attemptId', storedAttemptId);
      const resumeResponse = await fetch(resumeUrl, { headers });
      if (resumeResponse.ok) {
        payload = await resumeResponse.json();
      } else {
        localStorage.removeItem(attemptStorageKey);
      }
    }

    if (!payload) {
      const action = mode === 'wrong' ? 'wrong_attempt' : 'questions';
      const requestUrl = new URL(`${url}/functions/v1/hse-exam`);
      requestUrl.searchParams.set('action', action);
      requestUrl.searchParams.set('examId', examId);
      const response = await fetch(requestUrl, { headers });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || 'Could not load the examination.');
      payload = body;
    }

    if (
      payload.examId !== examId ||
      !Array.isArray(payload.questions) ||
      payload.questions.length !== expectedQuestionCount ||
      typeof payload.attemptId !== 'string' ||
      !payload.attemptId ||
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
      throw new Error('The examination bank or saved attempt is incomplete or invalid. Please contact the administrator.');
    }

    attemptId = payload.attemptId;
    localStorage.setItem(attemptStorageKey, attemptId);
    questions.push(...payload.questions);
    answers = Array.isArray(payload.answers) && payload.answers.length === questions.length
      ? payload.answers.map(value => value === null ? null : Number.isInteger(value) && value >= 0 && value <= 3 ? value : null)
      : new Array(questions.length).fill(null);
    current = Math.min(questions.length - 1, Math.max(0, Number(payload.currentIndex || 0)));
    document.getElementById('totalQuestions').textContent = questions.length;
    els.form.querySelector('button[type="submit"]').disabled = false;
    showStartMessage(payload.resumed ? 'Your previous attempt has been restored. You can continue where you stopped.' : '');
    await loadBookmarks();
  } catch (error) {
    showStartMessage(`Unable to load the examination: ${error.message}`);
  }
}

async function loadBookmarks() {
  try {
    const requestUrl = new URL(`${url}/functions/v1/hse-exam`);
    requestUrl.searchParams.set('action', 'bookmarks');
    requestUrl.searchParams.set('examId', examId);
    const response = await fetch(requestUrl, {
      headers:{ apikey:anonKey, Authorization:`Bearer ${accessToken}` }
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Could not load bookmarks.');
    bookmarkedPositions = new Set((payload.bookmarks || []).map(item => Number(item.question_position)));
  } catch {
    bookmarkedPositions = new Set();
  }
}

function queueProgressSave() {
  if (!attemptId || !accessToken || !questions.length) return;
  window.clearTimeout(progressSaveTimer);
  progressSaveTimer = window.setTimeout(() => {
    progressSaveInFlight = progressSaveInFlight.then(saveProgress).catch(error => {
      els.examMessage.textContent = `Progress could not be saved automatically: ${error.message}`;
    });
  }, 450);
}

async function saveProgress() {
  if (!attemptId || !accessToken) return;
  const response = await fetch(`${url}/functions/v1/hse-exam`, {
    method:'POST',
    headers:{
      apikey:anonKey,
      Authorization:`Bearer ${accessToken}`,
      'Content-Type':'application/json'
    },
    body:JSON.stringify({ action:'save_progress', examId, attemptId, answers, currentIndex:current })
  });
  const payload = await response.json();
  if (!response.ok || payload.saved !== true) throw new Error(payload.error || 'Progress save failed.');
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
      queueProgressSave();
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
  const questionIndex = current;
  const sourcePosition = Number(item.sourcePosition || item.position);
  els.questionText.textContent = item.question;
  els.questionSection.textContent = item.section || 'General';
  els.questionNumber.textContent = `Question ${current + 1} of ${questions.length}`;
  if (els.questionCritical) {
    els.questionCritical.hidden = item.isCritical !== true;
  }
  if (els.questionVisual) {
    els.questionVisual.replaceChildren();
    const visualUrl = typeof item.visualUrl === 'string' ? item.visualUrl : '';
    if (/^https:\/\//i.test(visualUrl)) {
      const image = document.createElement('img');
      image.src = visualUrl;
      image.alt = 'Question visual reference';
      image.loading = 'lazy';
      els.questionVisual.appendChild(image);
      els.questionVisual.hidden = false;
    } else {
      els.questionVisual.hidden = true;
    }
  }
  els.options.replaceChildren();
  item.options.forEach((optionText,index) => {
    const label = document.createElement('label');
    label.className = `option${answers[current] === index ? ' selected' : ''}`;
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = 'answer';
    input.value = String(index);
    input.checked = answers[current] === index;
    const value = document.createElement('span');
    value.textContent = optionText;
    const letter = document.createElement('strong');
    letter.className = 'option-letter';
    letter.textContent = String.fromCharCode(65 + index);
    input.addEventListener('change', () => {
      answers[questionIndex] = index;
      renderQuestion();
      updateProgress();
      queueProgressSave();
    });
    label.append(input,letter,value);
    els.options.appendChild(label);
  });
  if (els.bookmark) {
    const bookmarked = bookmarkedPositions.has(sourcePosition);
    els.bookmark.textContent = bookmarked ? '★ Bookmarked' : '☆ Bookmark';
    els.bookmark.setAttribute('aria-pressed', String(bookmarked));
    els.bookmark.disabled = !Number.isInteger(sourcePosition) || sourcePosition < 1;
  }
  els.prev.disabled = current === 0;
  els.next.textContent = current === questions.length - 1 ? 'Submit examination' : 'Next';
  updateProgress();
}

if (els.bookmark) {
  els.bookmark.addEventListener('click', async () => {
    const item = questions[current];
    if (!item) return;
    const position = Number(item.sourcePosition || item.position);
    const bookmarked = !bookmarkedPositions.has(position);
    els.bookmark.disabled = true;
    try {
      const response = await fetch(`${url}/functions/v1/hse-exam`, {
        method:'POST',
        headers:{ apikey:anonKey, Authorization:`Bearer ${accessToken}`, 'Content-Type':'application/json' },
        body:JSON.stringify({ action:'toggle_bookmark', examId, questionPosition:position, bookmarked })
      });
      const payload = await response.json();
      if (!response.ok || payload.saved !== true) throw new Error(payload.error || 'Bookmark could not be saved.');
      if (bookmarked) bookmarkedPositions.add(position);
      else bookmarkedPositions.delete(position);
      renderQuestion();
    } catch (error) {
      els.examMessage.textContent = error.message;
    } finally {
      els.bookmark.disabled = false;
    }
  });
}

els.prev.addEventListener('click', () => {
  if (current > 0) {
    current--;
    renderQuestion();
    queueProgressSave();
  }
});

els.next.addEventListener('click', () => {
  if (current < questions.length - 1) {
    current++;
    renderQuestion();
    queueProgressSave();
  } else {
    submitExam();
  }
});

if (els.printResult) els.printResult.addEventListener('click', () => window.print());
if (els.wrongAnswers) els.wrongAnswers.addEventListener('click', () => {
  location.href = `?exam=${encodeURIComponent(examId)}&mode=wrong`;
});

function renderResultDetails(review, sectionSummary) {
  if (els.sectionAnalysis) {
    els.sectionAnalysis.replaceChildren();
    if (Array.isArray(sectionSummary) && sectionSummary.length) {
      const heading = document.createElement('h2');
      heading.textContent = 'Performance by topic';
      els.sectionAnalysis.appendChild(heading);
      sectionSummary.forEach(item => {
        const row = document.createElement('div');
        row.className = 'section-analysis-row';
        const label = document.createElement('strong');
        label.textContent = item.section || 'General';
        const score = document.createElement('span');
        score.textContent = `${item.correct}/${item.total} · ${item.score}%`;
        row.append(label,score);
        els.sectionAnalysis.appendChild(row);
      });
    }
  }

  if (els.questionReview) {
    els.questionReview.replaceChildren();
    if (!Array.isArray(review) || !review.length) return;
    const heading = document.createElement('h2');
    heading.textContent = 'Review your answers';
    els.questionReview.appendChild(heading);

    review.forEach(item => {
      const card = document.createElement('article');
      card.className = 'review-question-card';
      const title = document.createElement('h3');
      title.textContent = `Question ${item.position}: ${item.question}`;
      card.appendChild(title);
      if (item.isCritical === true) {
        const critical = document.createElement('span');
        critical.className = 'critical-question-badge';
        critical.textContent = 'CRITICAL SAFETY';
        card.appendChild(critical);
      }
      if (typeof item.visualUrl === 'string' && /^https:\/\//i.test(item.visualUrl)) {
        const visual = document.createElement('img');
        visual.className = 'review-question-visual';
        visual.src = item.visualUrl;
        visual.alt = 'Question visual reference';
        visual.loading = 'lazy';
        card.appendChild(visual);
      }
      const status = document.createElement('p');
      status.className = item.isCorrect ? 'review-status correct' : 'review-status incorrect';
      status.textContent = item.isCorrect ? 'Correct answer' : item.selectedIndex === null ? 'Not answered' : 'Incorrect answer';
      card.appendChild(status);

      const list = document.createElement('ol');
      list.className = 'review-options';
      (item.options || []).forEach((option,index) => {
        const li = document.createElement('li');
        if (index === item.correctIndex) li.classList.add('is-correct');
        if (index === item.selectedIndex) li.classList.add('is-selected');
        const text = document.createElement('span');
        text.textContent = option;
        li.appendChild(text);
        const markers = [];
        if (index === item.selectedIndex) markers.push('Your answer');
        if (index === item.correctIndex) markers.push('Correct answer');
        if (markers.length) {
          const marker = document.createElement('small');
          marker.textContent = markers.join(' · ');
          li.appendChild(marker);
        }
        const optionExplanation = Array.isArray(item.optionExplanations) ? item.optionExplanations[index] : '';
        if (typeof optionExplanation === 'string' && optionExplanation.trim()) {
          const explanation = document.createElement('p');
          explanation.textContent = optionExplanation;
          li.appendChild(explanation);
        }
        list.appendChild(li);
      });
      card.appendChild(list);

      if (typeof item.explanation === 'string' && item.explanation.trim()) {
        const explanation = document.createElement('p');
        explanation.className = 'review-explanation';
        explanation.textContent = item.explanation;
        card.appendChild(explanation);
      } else {
        const note = document.createElement('p');
        note.className = 'review-explanation review-explanation-pending';
        note.textContent = 'Detailed explanations are not yet available for this question.';
        card.appendChild(note);
      }

      if (Array.isArray(item.references) && item.references.length) {
        const refs = document.createElement('div');
        refs.className = 'review-references';
        const label = document.createElement('strong');
        label.textContent = 'References';
        refs.appendChild(label);
        item.references.forEach(reference => {
          const href = typeof reference === 'string' ? reference : reference?.url;
          const refTitle = typeof reference === 'string' ? reference : reference?.title || reference?.standard || href;
          if (typeof href !== 'string' || !/^https:\/\//i.test(href)) return;
          const link = document.createElement('a');
          link.href = href;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          link.textContent = String(refTitle || href);
          refs.appendChild(link);
        });
        card.appendChild(refs);
      }
      els.questionReview.appendChild(card);
    });
  }
}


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
      body:JSON.stringify({action:'submit',examId,candidate,answers,turnstileToken:verifiedToken,attemptId})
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
    window.clearTimeout(progressSaveTimer);
    if (attemptStorageKey) localStorage.removeItem(attemptStorageKey);
    document.getElementById('resultStatus').textContent = passed ? '✓' : '×';
    document.getElementById('resultStatus').classList.toggle('failed', !passed);
    document.getElementById('resultTitle').textContent = passed ? 'Examination passed' : 'Examination not passed';
    document.getElementById('resultScore').textContent = `${payload.score}%`;
    document.getElementById('resultCorrect').textContent = `${payload.correct} / ${payload.total} correct`;
    document.getElementById('resultPassStatus').textContent = passed
      ? 'PASS — the required score is 60%.'
      : 'NOT PASS — the required score is 60%.';
    renderResultDetails(payload.review, payload.sectionSummary);
    if (els.wrongAnswers) {
      const wrongCount = Array.isArray(payload.review) ? payload.review.filter(item => item.isCorrect === false).length : 0;
      els.wrongAnswers.hidden = wrongCount === 0;
      els.wrongAnswers.textContent = `Practice ${wrongCount} wrong answer${wrongCount === 1 ? '' : 's'}`;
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
